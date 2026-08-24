#!/usr/bin/env python3
"""
CodeSentinel -- agentic AI vulnerability scanner for GitHub repositories.

Usage:
    python main.py --repo-url https://github.com/org/repo.git
    python main.py --repo-url https://github.com/org/repo.git --branch develop
    python main.py --check-keys

See README.md for full documentation.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from config import load_settings
from utils.logger import setup_logging

logger = logging.getLogger("codesentinel.main")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codesentinel",
        description="Agentic AI vulnerability scanner: static analysis + LLM review + LLM-as-judge validation.",
    )
    parser.add_argument("--repo-url", help="GitHub (or any git) repository URL to scan.")
    parser.add_argument("--branch", default=None, help="Branch to scan (default: repository default branch).")
    parser.add_argument("--output-dir", default=None, help="Directory to write reports to (overrides OUTPUT_DIR in .env).")
    parser.add_argument(
        "--check-keys",
        action="store_true",
        help="Validate that configured LLM API key(s) work with a minimal test call, then exit.",
    )
    parser.add_argument(
        "--skip-static",
        action="store_true",
        help="Skip all static-analysis tools and rely only on LLM analysis for this run.",
    )
    parser.add_argument(
        "--skip-judge",
        action="store_true",
        help="Skip the LLM-as-judge validation pass (not recommended -- increases false positives in the report).",
    )
    parser.add_argument("--keep-clone", action="store_true", help="Do not delete the cloned repo after scanning.")
    return parser


async def check_keys(settings) -> int:
    from agents.llm_providers import build_router

    problems = settings.validate()
    for p in problems:
        logger.warning(p)

    try:
        router = build_router(settings)
    except Exception as exc:  # noqa: BLE001
        logger.error("Could not build LLM router: %s", exc)
        return 1

    ok = True
    for client in router.clients:
        try:
            resp = await client.generate(
                "Respond with only the JSON object {\"status\": \"ok\"} and nothing else.",
                "ping",
                max_tokens=50,
                temperature=0.0,
            )
            logger.info("[%s / %s] responded: %s", client.name, client.model, resp.text.strip()[:100])
        except Exception as exc:  # noqa: BLE001
            logger.error("[%s / %s] FAILED: %s", client.name, client.model, exc)
            ok = False

    return 0 if ok else 1


async def async_main(args: argparse.Namespace) -> int:
    settings = load_settings()
    if args.output_dir:
        settings.output_dir = args.output_dir
    if args.skip_static:
        settings.enable_semgrep = settings.enable_bandit = settings.enable_gitleaks = settings.enable_dependency_audit = False
    if args.skip_judge:
        settings.enable_judge = False

    setup_logging(settings.log_level)

    if args.check_keys:
        return await check_keys(settings)

    if not args.repo_url:
        logger.error("Please provide --repo-url <git url>, or run with --check-keys to test your API key setup.")
        return 2

    for problem in settings.validate():
        logger.warning(problem)
    if not settings.anthropic_api_key and not settings.openai_api_key:
        return 1

    from agents.orchestrator import run_scan
    from scanners.repo_manager import RepoCloneError

    try:
        report = await run_scan(args.repo_url, args.branch, settings)
    except RepoCloneError as exc:
        logger.error("Could not clone repository: %s", exc)
        return 1
    except Exception as exc:  # noqa: BLE001
        logger.exception("Scan failed with an unexpected error: %s", exc)
        return 1

    s = report.summary
    logger.info("=" * 72)
    logger.info(
        "Scan complete: %d confirmed, %d needs review, %d rejected (out of %d raw findings).",
        s.total_findings_confirmed, s.total_findings_needs_review, s.total_findings_rejected, s.total_findings_raw,
    )
    logger.info("Reports are in: %s", settings.output_dir)
    logger.info("=" * 72)
    return 0


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()
    try:
        exit_code = asyncio.run(async_main(args))
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        exit_code = 130
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
