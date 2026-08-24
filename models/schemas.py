"""
Typed data models used throughout the CodeSentinel pipeline.

Using Pydantic gives us free validation at every hand-off point in the
pipeline (static scanner -> LLM analyzer -> LLM judge -> reporter), which
matters a lot in an agentic system where several independent components
(including LLMs) are producing structured data that the next stage trusts.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


# Lower number = more severe. Used for sorting reports.
SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class FindingSource(str, Enum):
    SEMGREP = "semgrep"
    BANDIT = "bandit"
    GITLEAKS = "gitleaks"
    DEPENDENCY_AUDIT = "dependency_audit"
    LLM_ANALYSIS = "llm_analysis"


class JudgeVerdict(str, Enum):
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class Finding(BaseModel):
    """A single, normalized security finding, regardless of which tool or
    model produced it. Everything downstream (dedup, judging, reporting)
    operates on this shape."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    file_path: str
    line_start: Optional[int] = None
    line_end: Optional[int] = None

    title: str
    description: str
    severity: Severity
    cwe: Optional[str] = None
    owasp_category: Optional[str] = None
    evidence: Optional[str] = None

    source: FindingSource
    analyzer_provider: Optional[str] = None  # "anthropic" | "openai" | tool name
    confidence: float = Field(default=0.6, ge=0.0, le=1.0)

    # Populated by the recommendation agent
    recommendation: Optional[str] = None
    fix_snippet: Optional[str] = None

    # Populated by the LLM-as-judge validation pass
    judge_verdict: Optional[JudgeVerdict] = None
    judge_rationale: Optional[str] = None
    judge_provider: Optional[str] = None
    final_severity: Optional[Severity] = None

    status: str = "pending"  # pending -> judged -> reported / discarded

    def dedupe_key(self) -> str:
        """A coarse key used to collapse near-duplicate findings that point
        at the same location (e.g. semgrep and the LLM both flagging the
        same SQL injection on the same line)."""
        bucket_start = (self.line_start or 0) // 3  # tolerate +/-2 line drift
        raw = f"{self.file_path}|{bucket_start}|{self.cwe or self.title.lower()[:40]}"
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]

    @property
    def effective_severity(self) -> Severity:
        return self.final_severity or self.severity


class ScanSummary(BaseModel):
    repo_url: str
    branch: Optional[str] = None
    commit_sha: Optional[str] = None
    started_at: datetime
    finished_at: Optional[datetime] = None
    files_discovered: int = 0
    files_analyzed_by_llm: int = 0
    total_findings_raw: int = 0
    total_findings_confirmed: int = 0
    total_findings_needs_review: int = 0
    total_findings_rejected: int = 0
    severity_breakdown: dict[str, int] = Field(default_factory=dict)
    providers_used: list[str] = Field(default_factory=list)
    provider_fallback_events: int = 0
    static_tools_used: list[str] = Field(default_factory=list)
    static_tools_skipped: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class ScanReport(BaseModel):
    summary: ScanSummary
    findings: list[Finding]
