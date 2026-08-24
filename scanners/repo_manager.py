"""
Repository acquisition and file discovery.

Clones a GitHub (or any git) repository into a temporary workspace with a
shallow clone (fast, and we don't need history), then walks the tree to
build the list of files that are worth analyzing, applying size/count
limits so a single scan can't blow up cost or runtime on a huge monorepo.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass

from scanners.language_detect import (
    DEPENDENCY_MANIFESTS,
    detect_language,
    is_analyzable_source,
    is_ignored_dir,
    is_ignored_file,
)

logger = logging.getLogger("codesentinel.repo")


class RepoCloneError(Exception):
    pass


@dataclass
class DiscoveredFile:
    abs_path: str
    rel_path: str
    language: str
    size_bytes: int


def _inject_token(repo_url: str, token: str | None) -> str:
    """Insert a GitHub token into an https:// URL for private-repo access,
    without ever logging or persisting the token."""
    if not token or not repo_url.startswith("https://"):
        return repo_url
    if "@" in repo_url.split("//", 1)[1].split("/", 1)[0]:
        return repo_url  # already has credentials embedded
    return re.sub(r"^https://", f"https://x-access-token:{token}@", repo_url)


def clone_repo(
    repo_url: str, branch: str | None, github_token: str | None, workdir: str | None = None
) -> tuple[str, str | None]:
    """Shallow-clones `repo_url` into a fresh temp directory created under
    `workdir` (or the OS default temp location if `workdir` is None -- the
    usual case). `workdir` is a *base* directory, not the exact clone
    destination, so repeated scans never collide with a leftover or
    non-empty folder; useful on Azure ML compute instances where the
    default OS temp location has limited space and you want clones to
    land on a different (larger) attached disk via CLONE_WORKDIR. Returns
    (local_path, commit_sha). Raises RepoCloneError on failure. The token,
    if any, is never included in log output."""
    if shutil.which("git") is None:
        raise RepoCloneError("git is not installed or not on PATH. Install git and try again.")

    if workdir:
        os.makedirs(workdir, exist_ok=True)
    dest = tempfile.mkdtemp(prefix="codesentinel_", dir=workdir)
    clone_url = _inject_token(repo_url, github_token)

    cmd = ["git", "clone", "--depth", "1"]
    if branch:
        cmd += ["--branch", branch]
    cmd += [clone_url, dest]

    logger.info("Cloning %s%s into temporary workspace...", repo_url, f" (branch: {branch})" if branch else "")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        # scrub any token that might have leaked into stderr before surfacing it
        safe_stderr = result.stderr.replace(github_token, "***") if github_token else result.stderr
        raise RepoCloneError(f"git clone failed: {safe_stderr.strip()}")

    commit_sha = None
    try:
        rev = subprocess.run(["git", "-C", dest, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
        if rev.returncode == 0:
            commit_sha = rev.stdout.strip()
    except Exception:  # noqa: BLE001 - commit sha is informational only
        pass

    return dest, commit_sha


def discover_files(repo_path: str, max_file_size_kb: int, max_files: int) -> list[DiscoveredFile]:
    """Walk the repo and return the list of source files worth sending to
    the LLM analyzer, plus flags which manifests exist for dependency
    auditing. Deterministically sorted so runs are reproducible."""
    discovered: list[DiscoveredFile] = []
    max_bytes = max_file_size_kb * 1024

    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if not is_ignored_dir(d)]
        for fname in sorted(files):
            if is_ignored_file(fname):
                continue
            abs_path = os.path.join(root, fname)
            rel_path = os.path.relpath(abs_path, repo_path)

            if not (is_analyzable_source(fname) or fname in DEPENDENCY_MANIFESTS):
                continue

            try:
                size = os.path.getsize(abs_path)
            except OSError:
                continue
            if size == 0 or size > max_bytes:
                if size > max_bytes:
                    logger.debug("Skipping %s: exceeds max file size (%d KB)", rel_path, max_file_size_kb)
                continue

            discovered.append(
                DiscoveredFile(abs_path=abs_path, rel_path=rel_path, language=detect_language(fname), size_bytes=size)
            )

    discovered.sort(key=lambda f: f.rel_path)

    if len(discovered) > max_files:
        logger.warning(
            "Repository has %d analyzable files; capping at MAX_FILES=%d (largest/first files kept, "
            "sorted alphabetically). Increase MAX_FILES in .env to scan more.",
            len(discovered), max_files,
        )
        discovered = discovered[:max_files]

    return discovered


def cleanup_repo(repo_path: str, keep: bool = False) -> None:
    if keep:
        logger.info("KEEP_CLONE is set; leaving cloned repo at %s", repo_path)
        return
    shutil.rmtree(repo_path, ignore_errors=True)
