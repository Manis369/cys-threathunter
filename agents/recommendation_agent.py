"""
Recommendation agent: generates specific, actionable remediation guidance
(and where useful, a corrected code snippet) for every finding that
survived the judge pass as CONFIRMED or NEEDS_REVIEW. Rejected findings
are skipped to save cost -- there's no point recommending a fix for a
false positive.
"""
from __future__ import annotations

import asyncio
import logging

from agents.judge_agent import read_context  # reuse the same context-window logic
from agents.llm_providers import LLMAllProvidersFailedError, LLMRouter
from agents.prompts import RECOMMENDER_SYSTEM_PROMPT, RECOMMENDER_USER_TEMPLATE
from models.schemas import Finding, JudgeVerdict

logger = logging.getLogger("codesentinel.recommender")


async def _recommend_one(router: LLMRouter, repo_path: str, finding: Finding, max_tokens: int, temperature: float) -> Finding:
    context_source = read_context(repo_path, finding.file_path, finding.line_start, finding.line_end)
    user_prompt = RECOMMENDER_USER_TEMPLATE.format(
        file_path=finding.file_path,
        line_start=finding.line_start,
        line_end=finding.line_end,
        title=finding.title,
        severity=finding.effective_severity.value,
        cwe=finding.cwe or "n/a",
        description=finding.description,
        evidence=finding.evidence or "n/a",
        context_source=context_source,
    )

    try:
        parsed, resp = await router.generate_json(
            RECOMMENDER_SYSTEM_PROMPT, user_prompt, max_tokens=max_tokens, temperature=temperature
        )
    except LLMAllProvidersFailedError as exc:
        logger.error("Recommendation generation failed for finding %s: %s", finding.id, exc)
        finding.recommendation = (
            "Automated recommendation generation failed for this finding. Please review manually; "
            "see the finding description and CWE reference above for remediation guidance."
        )
        return finding

    finding.recommendation = str(parsed.get("recommendation", ""))[:1500] or None
    fix = parsed.get("fix_snippet")
    finding.fix_snippet = str(fix)[:2000] if fix else None
    finding.status = "reported"
    return finding


async def generate_recommendations(
    router: LLMRouter,
    repo_path: str,
    findings: list[Finding],
    *,
    concurrency: int,
    max_tokens: int = 900,
    temperature: float = 0.2,
) -> list[Finding]:
    actionable = [f for f in findings if f.judge_verdict in (JudgeVerdict.CONFIRMED, JudgeVerdict.NEEDS_REVIEW)]
    skipped = [f for f in findings if f.judge_verdict == JudgeVerdict.REJECTED]
    for f in skipped:
        f.status = "discarded"

    if not actionable:
        return findings

    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def worker(finding: Finding) -> Finding:
        async with semaphore:
            return await _recommend_one(router, repo_path, finding, max_tokens, temperature)

    await asyncio.gather(*(worker(f) for f in actionable))
    logger.info("Generated recommendations for %d finding(s)", len(actionable))
    return findings
