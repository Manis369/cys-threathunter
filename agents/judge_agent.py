"""
LLM-as-judge validation agent.

This is the quality gate of the whole pipeline. Every finding -- whether
it came from a static tool (which can be noisy/false-positive-prone) or
from the LLM analyzer (which can hallucinate) -- is independently reviewed
by an LLM before it's allowed into the final report.

Where possible, the judge uses a *different* provider than the one that
produced the finding (cross-vendor validation), on the theory that two
independently-trained models are less likely to share the same blind
spots or biases. If only one provider is configured, judging still runs,
just without that cross-vendor guarantee.
"""
from __future__ import annotations

import asyncio
import logging
import os

from agents.llm_providers import LLMAllProvidersFailedError, LLMRouter
from agents.prompts import JUDGE_SYSTEM_PROMPT, JUDGE_USER_TEMPLATE
from models.schemas import Finding, JudgeVerdict, Severity

logger = logging.getLogger("codesentinel.judge")

VALID_SEVERITIES = {s.value for s in Severity}
VALID_VERDICTS = {v.value for v in JudgeVerdict}

CONTEXT_LINES_BEFORE = 8
CONTEXT_LINES_AFTER = 12


def read_context(repo_path: str, file_path: str, line_start: int | None, line_end: int | None) -> str:
    abs_path = os.path.join(repo_path, file_path)
    try:
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return "(source file unavailable for additional context)"

    if not lines:
        return "(empty file)"

    start = max(1, (line_start or 1) - CONTEXT_LINES_BEFORE)
    end = min(len(lines), (line_end or line_start or 1) + CONTEXT_LINES_AFTER)
    width = len(str(end))
    snippet = "".join(f"{i:>{width}}: {lines[i - 1]}" for i in range(start, end + 1) if i <= len(lines))
    return snippet


async def _judge_one(
    router: LLMRouter,
    repo_path: str,
    finding: Finding,
    max_tokens: int,
    temperature: float,
) -> Finding:
    context_source = read_context(repo_path, finding.file_path, finding.line_start, finding.line_end)
    user_prompt = JUDGE_USER_TEMPLATE.format(
        analyzer_provider_or_tool=finding.analyzer_provider or finding.source.value,
        file_path=finding.file_path,
        line_start=finding.line_start,
        line_end=finding.line_end,
        title=finding.title,
        severity=finding.severity.value,
        cwe=finding.cwe or "n/a",
        description=finding.description,
        evidence=finding.evidence or "n/a",
        context_source=context_source,
    )

    # Prefer a provider different from whichever produced this finding, for
    # independent cross-validation. Falls back to the same provider if only
    # one is configured.
    judge_preference = None
    other = router.other_than(finding.analyzer_provider)
    judge_preference = other.name

    try:
        parsed, resp = await router.generate_json(
            JUDGE_SYSTEM_PROMPT,
            user_prompt,
            max_tokens=max_tokens,
            temperature=temperature,
            preferred_provider=judge_preference,
        )
    except LLMAllProvidersFailedError as exc:
        logger.error("Judge failed for finding %s (%s:%s): %s", finding.id, finding.file_path, finding.line_start, exc)
        finding.judge_verdict = JudgeVerdict.NEEDS_REVIEW
        finding.judge_rationale = "Automated judge could not be reached; flagged for manual review."
        finding.status = "judged"
        return finding

    verdict = str(parsed.get("verdict", "NEEDS_REVIEW")).upper()
    if verdict not in VALID_VERDICTS:
        verdict = "NEEDS_REVIEW"

    adjusted_sev = str(parsed.get("adjusted_severity", finding.severity.value)).upper()
    if adjusted_sev not in VALID_SEVERITIES:
        adjusted_sev = finding.severity.value

    finding.judge_verdict = JudgeVerdict(verdict)
    finding.judge_rationale = str(parsed.get("rationale", ""))[:1000]
    finding.judge_provider = resp.provider
    finding.final_severity = Severity(adjusted_sev)
    finding.status = "judged"
    return finding


async def judge_findings(
    router: LLMRouter,
    repo_path: str,
    findings: list[Finding],
    *,
    concurrency: int,
    max_tokens: int = 800,
    temperature: float = 0.0,
) -> list[Finding]:
    if not findings:
        return []

    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def worker(finding: Finding) -> Finding:
        async with semaphore:
            return await _judge_one(router, repo_path, finding, max_tokens, temperature)

    judged = await asyncio.gather(*(worker(f) for f in findings))

    confirmed = sum(1 for f in judged if f.judge_verdict == JudgeVerdict.CONFIRMED)
    rejected = sum(1 for f in judged if f.judge_verdict == JudgeVerdict.REJECTED)
    review = sum(1 for f in judged if f.judge_verdict == JudgeVerdict.NEEDS_REVIEW)
    logger.info("Judge pass complete: %d confirmed, %d rejected, %d needs review", confirmed, rejected, review)

    return list(judged)
