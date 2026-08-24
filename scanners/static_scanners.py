"""
Wrappers around established open-source static-analysis tools: Semgrep,
Bandit, Gitleaks, and dependency-CVE auditors (pip-audit / npm audit).

Design principle: static analysis is deterministic and fast, and catches
things (known-CVE dependencies, leaked credentials matching known patterns)
that an LLM is comparatively unreliable at. Every tool here is optional and
fails soft: if the binary isn't installed, we log a warning, note it in the
scan summary, and continue -- a missing tool never crashes the pipeline.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile

from models.schemas import Finding, FindingSource, Severity

logger = logging.getLogger("codesentinel.static")

SEMGREP_SEVERITY_MAP = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
BANDIT_SEVERITY_MAP = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


def _tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def run_semgrep(repo_path: str, timeout: int = 300) -> list[Finding]:
    if not _tool_available("semgrep"):
        logger.warning("semgrep not found on PATH -- skipping Semgrep scan. (pip install semgrep)")
        return []

    findings: list[Finding] = []
    cmd = ["semgrep", "--config", "auto", "--json", "--quiet", "--timeout", str(timeout), repo_path]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 30)
    except subprocess.TimeoutExpired:
        logger.warning("semgrep timed out after %ss -- skipping.", timeout)
        return []
    except Exception as exc:  # noqa: BLE001
        logger.warning("semgrep failed to run: %s", exc)
        return []

    if not result.stdout.strip():
        return []

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        logger.warning("semgrep produced non-JSON output -- skipping its results.")
        return []

    for r in data.get("results", []):
        extra = r.get("extra", {})
        metadata = extra.get("metadata", {})
        sev = SEMGREP_SEVERITY_MAP.get(extra.get("severity", "WARNING"), Severity.MEDIUM)
        cwe = metadata.get("cwe")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else None
        owasp = metadata.get("owasp")
        if isinstance(owasp, list):
            owasp = owasp[0] if owasp else None

        findings.append(
            Finding(
                file_path=os.path.relpath(r.get("path", ""), repo_path),
                line_start=r.get("start", {}).get("line"),
                line_end=r.get("end", {}).get("line"),
                title=r.get("check_id", "semgrep-finding").split(".")[-1].replace("-", " ").title(),
                description=extra.get("message", "Semgrep flagged this pattern as a potential issue."),
                severity=sev,
                cwe=cwe,
                owasp_category=owasp,
                evidence=extra.get("lines"),
                source=FindingSource.SEMGREP,
                analyzer_provider="semgrep",
                confidence=0.6,
            )
        )
    logger.info("semgrep: %d finding(s)", len(findings))
    return findings


def run_bandit(repo_path: str, timeout: int = 180) -> list[Finding]:
    if not _tool_available("bandit"):
        logger.warning("bandit not found on PATH -- skipping Bandit (Python) scan. (pip install bandit)")
        return []

    findings: list[Finding] = []
    cmd = ["bandit", "-r", repo_path, "-f", "json", "-q"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        logger.warning("bandit timed out after %ss -- skipping.", timeout)
        return []
    except Exception as exc:  # noqa: BLE001
        logger.warning("bandit failed to run: %s", exc)
        return []

    if not result.stdout.strip():
        return []

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        logger.warning("bandit produced non-JSON output -- skipping its results.")
        return []

    for r in data.get("results", []):
        sev = BANDIT_SEVERITY_MAP.get(r.get("issue_severity", "MEDIUM"), Severity.MEDIUM)
        cwe = r.get("issue_cwe", {}).get("id")
        findings.append(
            Finding(
                file_path=os.path.relpath(r.get("filename", ""), repo_path),
                line_start=r.get("line_number"),
                line_end=r.get("line_number"),
                title=r.get("test_name", "bandit-finding"),
                description=r.get("issue_text", ""),
                severity=sev,
                cwe=f"CWE-{cwe}" if cwe else None,
                owasp_category=None,
                evidence=r.get("code"),
                source=FindingSource.BANDIT,
                analyzer_provider="bandit",
                confidence=0.6 if r.get("issue_confidence") == "LOW" else 0.75,
            )
        )
    logger.info("bandit: %d finding(s)", len(findings))
    return findings


def run_gitleaks(repo_path: str, timeout: int = 180) -> list[Finding]:
    if not _tool_available("gitleaks"):
        logger.warning(
            "gitleaks not found on PATH -- skipping secret scanning. "
            "(see https://github.com/gitleaks/gitleaks#installing)"
        )
        return []

    findings: list[Finding] = []
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_path = tmp.name

    try:
        cmd = ["gitleaks", "detect", "--source", repo_path, "--no-git", "-f", "json", "-r", report_path]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            # gitleaks exits non-zero when leaks are found -- that's expected, not an error.
        except subprocess.TimeoutExpired:
            logger.warning("gitleaks timed out after %ss -- skipping.", timeout)
            return []
        except Exception as exc:  # noqa: BLE001
            logger.warning("gitleaks failed to run: %s", exc)
            return []

        if not os.path.exists(report_path) or os.path.getsize(report_path) == 0:
            logger.info("gitleaks: 0 finding(s)")
            return []

        with open(report_path, "r", encoding="utf-8", errors="ignore") as f:
            try:
                data = json.load(f)
            except json.JSONDecodeError:
                logger.warning("gitleaks produced non-JSON output -- skipping its results.")
                return []

        for r in data or []:
            findings.append(
                Finding(
                    file_path=os.path.relpath(r.get("File", ""), repo_path) if os.path.isabs(r.get("File", "")) else r.get("File", ""),
                    line_start=r.get("StartLine"),
                    line_end=r.get("EndLine"),
                    title=f"Hardcoded secret detected: {r.get('RuleID', 'unknown-rule')}",
                    description=(
                        f"Gitleaks matched rule '{r.get('RuleID')}', which indicates a potential "
                        f"hardcoded credential or secret committed to the repository."
                    ),
                    severity=Severity.CRITICAL,
                    cwe="CWE-798",
                    owasp_category="A02:2021-Cryptographic Failures",
                    evidence=r.get("Match", "")[:300],
                    source=FindingSource.GITLEAKS,
                    analyzer_provider="gitleaks",
                    confidence=0.8,
                )
            )
    finally:
        try:
            os.unlink(report_path)
        except OSError:
            pass

    logger.info("gitleaks: %d finding(s)", len(findings))
    return findings


def run_dependency_audit(repo_path: str, timeout: int = 180) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_run_pip_audit(repo_path, timeout))
    findings.extend(_run_npm_audit(repo_path, timeout))
    logger.info("dependency audit: %d finding(s)", len(findings))
    return findings


def _run_pip_audit(repo_path: str, timeout: int) -> list[Finding]:
    req_files = [f for f in ("requirements.txt", "requirements-dev.txt") if os.path.exists(os.path.join(repo_path, f))]
    if not req_files:
        return []
    if not _tool_available("pip-audit"):
        logger.warning("pip-audit not found on PATH -- skipping Python dependency CVE audit. (pip install pip-audit)")
        return []

    findings: list[Finding] = []
    for req_file in req_files:
        cmd = ["pip-audit", "-r", os.path.join(repo_path, req_file), "-f", "json"]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            logger.warning("pip-audit failed on %s: %s", req_file, exc)
            continue
        if not result.stdout.strip():
            continue
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            continue

        deps = data if isinstance(data, list) else data.get("dependencies", [])
        for dep in deps:
            for vuln in dep.get("vulns", []):
                findings.append(
                    Finding(
                        file_path=req_file,
                        title=f"Vulnerable dependency: {dep.get('name')} {dep.get('version')} ({vuln.get('id')})",
                        description=(vuln.get("description") or "Known vulnerability in this dependency version.")[:600],
                        severity=Severity.HIGH,
                        cwe=None,
                        owasp_category="A06:2021-Vulnerable and Outdated Components",
                        evidence=f"{dep.get('name')}=={dep.get('version')}",
                        source=FindingSource.DEPENDENCY_AUDIT,
                        analyzer_provider="pip-audit",
                        confidence=0.85,
                    )
                )
    return findings


def _run_npm_audit(repo_path: str, timeout: int) -> list[Finding]:
    pkg_lock = os.path.join(repo_path, "package-lock.json")
    if not os.path.exists(pkg_lock) or not _tool_available("npm"):
        if os.path.exists(pkg_lock):
            logger.warning("npm not found on PATH -- skipping Node dependency CVE audit.")
        return []

    findings: list[Finding] = []
    cmd = ["npm", "audit", "--json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=repo_path)
    except Exception as exc:  # noqa: BLE001
        logger.warning("npm audit failed to run: %s", exc)
        return []
    if not result.stdout.strip():
        return []
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    vulnerabilities = data.get("vulnerabilities", {})
    sev_map = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "moderate": Severity.MEDIUM, "low": Severity.LOW}
    for name, v in vulnerabilities.items():
        via = v.get("via", [])
        title_bits = [x.get("title") for x in via if isinstance(x, dict) and x.get("title")]
        findings.append(
            Finding(
                file_path="package.json",
                title=f"Vulnerable dependency: {name} ({v.get('severity', 'unknown')})",
                description="; ".join(title_bits) or f"npm audit flagged '{name}' as vulnerable.",
                severity=sev_map.get(v.get("severity"), Severity.MEDIUM),
                cwe=None,
                owasp_category="A06:2021-Vulnerable and Outdated Components",
                evidence=f"range: {v.get('range', 'n/a')}",
                source=FindingSource.DEPENDENCY_AUDIT,
                analyzer_provider="npm-audit",
                confidence=0.85,
            )
        )
    return findings
