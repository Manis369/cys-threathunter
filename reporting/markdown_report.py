"""Human-readable Markdown report writer."""
from __future__ import annotations

import os

from models.schemas import JudgeVerdict, ScanReport, SEVERITY_RANK, Severity

SEVERITY_EMOJI = {
    Severity.CRITICAL: "\U0001F534",  # red circle
    Severity.HIGH: "\U0001F7E0",  # orange circle
    Severity.MEDIUM: "\U0001F7E1",  # yellow circle
    Severity.LOW: "\U0001F535",  # blue circle
    Severity.INFO: "⚪",  # white circle
}


def _fmt_loc(f) -> str:
    if f.line_start and f.line_end and f.line_start != f.line_end:
        return f"{f.file_path}:{f.line_start}-{f.line_end}"
    if f.line_start:
        return f"{f.file_path}:{f.line_start}"
    return f.file_path


def write_markdown_report(report: ScanReport, output_dir: str, filename: str = "scan_report.md") -> str:
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, filename)
    s = report.summary

    reportable = [f for f in report.findings if f.judge_verdict != JudgeVerdict.REJECTED]
    reportable.sort(key=lambda f: (SEVERITY_RANK[f.effective_severity], f.file_path, f.line_start or 0))

    lines: list[str] = []
    lines.append("# CodeSentinel AI Security Scan Report")
    lines.append("")
    lines.append(f"**Repository:** {s.repo_url}" + (f" (branch: `{s.branch}`)" if s.branch else ""))
    if s.commit_sha:
        lines.append(f"**Commit:** `{s.commit_sha}`")
    lines.append(f"**Scan started:** {s.started_at.isoformat()}")
    if s.finished_at:
        lines.append(f"**Scan finished:** {s.finished_at.isoformat()}")
    lines.append(f"**Files discovered / analyzed by LLM:** {s.files_discovered} / {s.files_analyzed_by_llm}")
    lines.append(f"**LLM providers used:** {', '.join(s.providers_used) or 'none'}")
    if s.provider_fallback_events:
        lines.append(f"**Provider fallback events:** {s.provider_fallback_events} (a provider failed and the pipeline automatically switched over)")
    lines.append(f"**Static tools used:** {', '.join(s.static_tools_used) or 'none'}")
    if s.static_tools_skipped:
        lines.append(f"**Static tools skipped (not installed):** {', '.join(s.static_tools_skipped)}")
    lines.append("")

    lines.append("## Executive Summary")
    lines.append("")
    lines.append(f"- **Raw findings generated (static tools + LLM analysis):** {s.total_findings_raw}")
    lines.append(f"- **Confirmed by LLM-as-judge:** {s.total_findings_confirmed}")
    lines.append(f"- **Needs human review (judge was uncertain):** {s.total_findings_needs_review}")
    lines.append(f"- **Rejected as false positives by judge:** {s.total_findings_rejected}")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in Severity:
        count = s.severity_breakdown.get(sev.value, 0)
        if count:
            lines.append(f"| {SEVERITY_EMOJI[sev]} {sev.value} | {count} |")
    lines.append("")

    if s.errors:
        lines.append("## Warnings / Errors During Scan")
        lines.append("")
        for e in s.errors:
            lines.append(f"- {e}")
        lines.append("")

    lines.append("## Findings")
    lines.append("")

    if not reportable:
        lines.append("No confirmed or reviewable findings. Nice work -- but remember automated review is not a guarantee.")
    else:
        current_sev = None
        for f in reportable:
            if f.effective_severity != current_sev:
                current_sev = f.effective_severity
                lines.append(f"### {SEVERITY_EMOJI[current_sev]} {current_sev.value}")
                lines.append("")

            verdict_note = {
                JudgeVerdict.CONFIRMED: "✅ Confirmed by independent LLM judge",
                JudgeVerdict.NEEDS_REVIEW: "⚠️ Flagged NEEDS REVIEW by judge -- verify manually",
                None: "⚠️ Not independently judged",
            }.get(f.judge_verdict, "")

            lines.append(f"#### {f.title}")
            lines.append("")
            lines.append(f"- **Location:** `{_fmt_loc(f)}`")
            lines.append(f"- **Source:** {f.source.value}" + (f" (analyzed by: {f.analyzer_provider})" if f.analyzer_provider else ""))
            if f.cwe:
                lines.append(f"- **CWE:** {f.cwe}")
            if f.owasp_category:
                lines.append(f"- **OWASP category:** {f.owasp_category}")
            lines.append(f"- **Confidence:** {f.confidence:.2f}")
            lines.append(f"- **Judge verdict:** {verdict_note}" + (f" (via {f.judge_provider})" if f.judge_provider else ""))
            lines.append("")
            lines.append(f"{f.description}")
            lines.append("")
            if f.evidence:
                lines.append("**Evidence:**")
                lines.append("```")
                lines.append(f.evidence)
                lines.append("```")
            if f.judge_rationale:
                lines.append(f"**Judge rationale:** {f.judge_rationale}")
                lines.append("")
            if f.recommendation:
                lines.append("**Recommended fix:**")
                lines.append("")
                lines.append(f.recommendation)
                lines.append("")
            if f.fix_snippet:
                lines.append("```")
                lines.append(f.fix_snippet)
                lines.append("```")
            lines.append("")
            lines.append("---")
            lines.append("")

    lines.append("## Methodology")
    lines.append("")
    lines.append(
        "This report was produced by CodeSentinel, an agentic pipeline that combines deterministic "
        "static-analysis tools (Semgrep, Bandit, Gitleaks, dependency CVE auditors) with LLM-based "
        "semantic code review (Anthropic Claude and/or OpenAI GPT models, with automatic fallback "
        "between providers), followed by an independent LLM-as-judge validation pass that confirms, "
        "rejects, or flags each finding for human review, and adjusts severity where warranted."
    )
    lines.append("")
    lines.append(
        "**This is an AI-assisted report, not a substitute for manual security review or a "
        "professional penetration test.** LLMs can miss vulnerabilities or, more rarely, produce "
        "incorrect analysis despite the judge validation step. Treat `NEEDS_REVIEW` items as requiring "
        "human judgement, and treat this report as one input into your security process, not the final word."
    )
    lines.append("")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    return path
