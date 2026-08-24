"""Deduplication of findings that point at essentially the same issue,
e.g. Semgrep and the LLM analyzer both flagging the same SQL injection on
the same line. We keep the highest-confidence finding from each cluster
but merge sources so the report shows corroboration."""
from __future__ import annotations

from models.schemas import Finding


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    buckets: dict[str, list[Finding]] = {}
    for f in findings:
        buckets.setdefault(f.dedupe_key(), []).append(f)

    deduped: list[Finding] = []
    for group in buckets.values():
        if len(group) == 1:
            deduped.append(group[0])
            continue
        # Keep the highest-confidence finding; note corroboration in its description.
        group.sort(key=lambda f: f.confidence, reverse=True)
        best = group[0]
        other_sources = sorted({g.source.value for g in group[1:]})
        if other_sources:
            best.description = (
                f"{best.description}\n\n(Corroborated by additional tool(s): {', '.join(other_sources)}.)"
            )
            best.confidence = min(1.0, best.confidence + 0.1 * len(other_sources))
        deduped.append(best)

    return deduped
