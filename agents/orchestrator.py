"""
The agentic orchestrator: coordinates the full pipeline from repo clone
through static scanning, LLM analysis, LLM-as-judge validation,
recommendation generation, and report writing.

Pipeline stages:
  1. Clone the target repository (shallow clone).
  2. Discover analyzable files.
  3. Run static-analysis tools (Semgrep, Bandit, Gitleaks, dep audits) --
     concurrently, each failing soft if not installed.
  4. Run the LLM code-analyzer agent over every file/chunk, with the
     static findings as extra context. Provider fallback is automatic
     (see agents.llm_providers.LLMRouter).
  5. Deduplicate findings across sources.
  6. Run the LLM-as-judge agent over every remaining finding to confirm,
     reject, or flag it for human review, and re-rate severity.
  7. Run the recommendation agent over confirmed/needs-review findings.
  8. Assemble a ScanReport and write Markdown + JSON reports.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from agents.code_analyzer_agent import analyze_files
from agents.judge_agent import judge_findings
from agents.llm_providers import build_router
from agents.recommendation_agent import generate_recommendations
from config import Settings
from models.schemas import Finding, JudgeVerdict, ScanReport, ScanSummary
from reporting.json_report import write_json_report
from reporting.markdown_report import write_markdown_report
from scanners.repo_manager import cleanup_repo, clone_repo, discover_files
from scanners.static_scanners import run_bandit, run_dependency_audit, run_gitleaks, run_semgrep
from utils.dedupe import dedupe_findings

logger = logging.getLogger("codesentinel.orchestrator")


async def _run_static_scanners(repo_path: str, settings: Settings) -> tuple[list[Finding], list[str], list[str]]:
    """Runs enabled static scanners concurrently (each is blocking/subprocess-based,
    so we offload to threads). Returns (findings, tools_used, tools_skipped)."""
    tasks = {}
    if settings.enable_semgrep:
        tasks["semgrep"] = asyncio.to_thread(run_semgrep, repo_path)
    if settings.enable_bandit:
        tasks["bandit"] = asyncio.to_thread(run_bandit, repo_path)
    if settings.enable_gitleaks:
        tasks["gitleaks"] = asyncio.to_thread(run_gitleaks, repo_path)
    if settings.enable_dependency_audit:
        tasks["dependency_audit"] = asyncio.to_thread(run_dependency_audit, repo_path)

    findings: list[Finding] = []
    used, skipped = [], []

    if not tasks:
        return findings, used, skipped

    results = await asyncio.gather(*tasks.values(), return_exceptions=True)
    for (name, _), result in zip(tasks.items(), results):
        if isinstance(result, Exception):
            logger.warning("Static scanner '%s' raised an exception and was skipped: %s", name, result)
            skipped.append(name)
            continue
        if result:
            findings.extend(result)
            used.append(name)
        else:
            # An empty result can mean "clean" or "tool missing" -- the scanner
            # functions already log a warning in the latter case.
            used.append(name)

    return findings, used, skipped


async def run_scan(repo_url: str, branch: str | None, settings: Settings) -> ScanReport:
    started_at = datetime.now(timezone.utc)
    errors: list[str] = []

    router = build_router(settings)
    logger.info("LLM providers configured (priority order): %s", ", ".join(router.client_names()))

    repo_path, commit_sha = clone_repo(repo_url, branch, settings.github_token, workdir=settings.clone_workdir)
    logger.info("Cloned to %s (commit: %s)", repo_path, commit_sha or "unknown")

    try:
        files = discover_files(repo_path, settings.max_file_size_kb, settings.max_files)
        logger.info("Discovered %d analyzable file(s)", len(files))

        static_findings, static_used, static_skipped = await _run_static_scanners(repo_path, settings)
        logger.info("Static analysis produced %d raw finding(s)", len(static_findings))

        llm_findings: list[Finding] = []
        if settings.enable_llm_analysis and files:
            llm_findings = await analyze_files(
                router,
                files,
                static_findings,
                chunk_char_limit=settings.chunk_char_limit,
                concurrency=settings.llm_concurrency,
                max_tokens=settings.llm_max_tokens,
                temperature=settings.llm_temperature,
                preferred_provider=settings.primary_provider,
            )

        all_findings = dedupe_findings(static_findings + llm_findings)
        total_raw = len(all_findings)
        logger.info("Total findings after dedup: %d", total_raw)

        if settings.enable_judge and all_findings:
            all_findings = await judge_findings(
                router,
                repo_path,
                all_findings,
                concurrency=settings.llm_concurrency,
            )
        else:
            for f in all_findings:
                f.judge_verdict = JudgeVerdict.NEEDS_REVIEW
                f.judge_rationale = "Judge pass was disabled for this scan (ENABLE_JUDGE=false)."
                f.final_severity = f.severity

        all_findings = await generate_recommendations(
            router,
            repo_path,
            all_findings,
            concurrency=settings.llm_concurrency,
        )

        confirmed = [f for f in all_findings if f.judge_verdict == JudgeVerdict.CONFIRMED]
        needs_review = [f for f in all_findings if f.judge_verdict == JudgeVerdict.NEEDS_REVIEW]
        rejected = [f for f in all_findings if f.judge_verdict == JudgeVerdict.REJECTED]

        severity_breakdown: dict[str, int] = {}
        for f in all_findings:
            if f.judge_verdict == JudgeVerdict.REJECTED:
                continue
            key = f.effective_severity.value
            severity_breakdown[key] = severity_breakdown.get(key, 0) + 1

        summary = ScanSummary(
            repo_url=repo_url,
            branch=branch,
            commit_sha=commit_sha,
            started_at=started_at,
            finished_at=datetime.now(timezone.utc),
            files_discovered=len(files),
            files_analyzed_by_llm=len(files) if settings.enable_llm_analysis else 0,
            total_findings_raw=total_raw,
            total_findings_confirmed=len(confirmed),
            total_findings_needs_review=len(needs_review),
            total_findings_rejected=len(rejected),
            severity_breakdown=severity_breakdown,
            providers_used=router.client_names(),
            provider_fallback_events=router.fallback_events,
            static_tools_used=static_used,
            static_tools_skipped=static_skipped,
            errors=errors,
        )

        report = ScanReport(summary=summary, findings=all_findings)

        md_path = write_markdown_report(report, settings.output_dir)
        json_path = write_json_report(report, settings.output_dir)
        logger.info("Reports written: %s | %s", md_path, json_path)

        return report
    finally:
        cleanup_repo(repo_path, keep=settings.keep_clone)
