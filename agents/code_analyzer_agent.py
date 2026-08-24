"""
LLM security-analysis agent.

Reads each discovered source file (chunked if large), gives the model any
relevant static-analysis findings for that file as extra context, and asks
it to independently identify security vulnerabilities. Runs with bounded
concurrency across files/chunks, and every call goes through the
LLMRouter, so provider fallback and retries are automatic.
"""
from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING

from agents.llm_providers import LLMAllProvidersFailedError, LLMRouter
from agents.prompts import ANALYZER_SYSTEM_PROMPT, ANALYZER_USER_TEMPLATE
from models.schemas import Finding, FindingSource, Severity

if TYPE_CHECKING:
    from scanners.repo_manager import DiscoveredFile

logger = logging.getLogger("codesentinel.analyzer")

VALID_SEVERITIES = {s.value for s in Severity}


def _number_lines(text: str, start: int = 1) -> str:
    lines = text.splitlines()
    width = len(str(start + len(lines)))
    return "\n".join(f"{(start + i):>{width}}: {line}" for i, line in enumerate(lines))


def _chunk_file(content: str, char_limit: int) -> list[tuple[str, int]]:
    """Split file content into chunks under `char_limit` chars, on line
    boundaries, tracking each chunk's starting line number (1-indexed)."""
    lines = content.splitlines()
    chunks: list[tuple[str, int]] = []
    current: list[str] = []
    current_len = 0
    start_line = 1

    for idx, line in enumerate(lines, start=1):
        if current and current_len + len(line) + 1 > char_limit:
            chunks.append(("\n".join(current), start_line))
            start_line = idx
            current, current_len = [], 0
        current.append(line)
        current_len += len(line) + 1

    if current:
        chunks.append(("\n".join(current), start_line))

    return chunks or [("", 1)]


def _format_static_context(static_findings_for_file: list[Finding]) -> str:
    if not static_findings_for_file:
        return "No static-analysis findings were reported for this file."
    lines = ["Static-analysis tools reported the following in this file (verify, don't just trust):"]
    for f in static_findings_for_file:
        lines.append(f"  - [{f.source.value}] line {f.line_start}: {f.title} ({f.severity.value})")
    return "\n".join(lines)


async def _analyze_chunk(
    router: LLMRouter,
    file_path: str,
    language: str,
    chunk_text: str,
    line_offset: int,
    chunk_index: int,
    chunk_total: int,
    static_context: str,
    max_tokens: int,
    temperature: float,
    preferred_provider: str | None,
) -> list[Finding]:
    numbered = _number_lines(chunk_text, start=line_offset)
    user_prompt = ANALYZER_USER_TEMPLATE.format(
        file_path=file_path,
        language=language,
        chunk_index=chunk_index,
        chunk_total=chunk_total,
        line_offset_start=line_offset,
        line_offset_end=line_offset + len(chunk_text.splitlines()) - 1,
        static_findings_context=static_context,
        numbered_source=numbered,
    )

    try:
        parsed, resp = await router.generate_json(
            ANALYZER_SYSTEM_PROMPT,
            user_prompt,
            max_tokens=max_tokens,
            temperature=temperature,
            preferred_provider=preferred_provider,
        )
    except LLMAllProvidersFailedError as exc:
        logger.error("LLM analysis failed for %s (chunk %d/%d): %s", file_path, chunk_index, chunk_total, exc)
        return []

    results: list[Finding] = []
    for item in parsed.get("findings", []) or []:
        severity = str(item.get("severity", "MEDIUM")).upper()
        if severity not in VALID_SEVERITIES:
            severity = "MEDIUM"
        try:
            results.append(
                Finding(
                    file_path=file_path,
                    line_start=item.get("line_start"),
                    line_end=item.get("line_end") or item.get("line_start"),
                    title=str(item.get("title", "Untitled finding"))[:200],
                    description=str(item.get("description", ""))[:2000],
                    severity=Severity(severity),
                    cwe=item.get("cwe"),
                    owasp_category=item.get("owasp_category"),
                    evidence=str(item.get("evidence", ""))[:500] or None,
                    source=FindingSource.LLM_ANALYSIS,
                    analyzer_provider=resp.provider,
                    confidence=float(item.get("confidence", 0.6) or 0.6),
                )
            )
        except Exception as exc:  # noqa: BLE001 - a malformed item shouldn't drop the whole batch
            logger.warning("Skipping malformed finding from LLM for %s: %s", file_path, exc)

    return results


async def analyze_files(
    router: LLMRouter,
    files: list["DiscoveredFile"],
    static_findings: list[Finding],
    *,
    chunk_char_limit: int,
    concurrency: int,
    max_tokens: int,
    temperature: float,
    preferred_provider: str | None = None,
    progress_cb=None,
) -> list[Finding]:
    """Run LLM security analysis across all files with bounded concurrency."""
    static_by_file: dict[str, list[Finding]] = {}
    for f in static_findings:
        static_by_file.setdefault(f.file_path, []).append(f)

    semaphore = asyncio.Semaphore(max(1, concurrency))
    all_findings: list[Finding] = []
    lock = asyncio.Lock()

    async def worker(discovered_file: "DiscoveredFile"):
        try:
            with open(discovered_file.abs_path, "r", encoding="utf-8", errors="ignore") as fh:
                content = fh.read()
        except OSError as exc:
            logger.warning("Could not read %s: %s", discovered_file.rel_path, exc)
            return

        if not content.strip():
            return

        chunks = _chunk_file(content, chunk_char_limit)
        static_context = _format_static_context(static_by_file.get(discovered_file.rel_path, []))

        for idx, (chunk_text, line_offset) in enumerate(chunks, start=1):
            async with semaphore:
                findings = await _analyze_chunk(
                    router,
                    discovered_file.rel_path,
                    discovered_file.language,
                    chunk_text,
                    line_offset,
                    idx,
                    len(chunks),
                    static_context,
                    max_tokens,
                    temperature,
                    preferred_provider,
                )
            async with lock:
                all_findings.extend(findings)

        if progress_cb:
            progress_cb(discovered_file.rel_path)

    await asyncio.gather(*(worker(f) for f in files))
    logger.info("LLM analysis: %d finding(s) across %d file(s)", len(all_findings), len(files))
    return all_findings
