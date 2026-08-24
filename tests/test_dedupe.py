from models.schemas import Finding, FindingSource, Severity
from utils.dedupe import dedupe_findings


def _finding(**overrides) -> Finding:
    base = dict(
        file_path="app.py",
        line_start=10,
        line_end=10,
        title="SQL Injection",
        description="desc",
        severity=Severity.HIGH,
        cwe="CWE-89",
        source=FindingSource.SEMGREP,
        analyzer_provider="semgrep",
        confidence=0.6,
    )
    base.update(overrides)
    return Finding(**base)


def test_dedupe_collapses_same_location_and_cwe():
    f1 = _finding(source=FindingSource.SEMGREP, analyzer_provider="semgrep", confidence=0.6)
    f2 = _finding(source=FindingSource.LLM_ANALYSIS, analyzer_provider="anthropic", confidence=0.8)
    result = dedupe_findings([f1, f2])
    assert len(result) == 1
    assert result[0].confidence >= 0.8
    assert "semgrep" in result[0].description


def test_dedupe_keeps_distinct_findings():
    f1 = _finding(line_start=10, title="SQL Injection", cwe="CWE-89")
    f2 = _finding(line_start=200, title="Hardcoded secret", cwe="CWE-798")
    result = dedupe_findings([f1, f2])
    assert len(result) == 2
