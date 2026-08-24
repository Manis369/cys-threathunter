"""Lightweight extension-based language detection and file filtering."""
from __future__ import annotations

import os

EXTENSION_LANGUAGE_MAP = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript (React)",
    ".ts": "TypeScript",
    ".tsx": "TypeScript (React)",
    ".java": "Java",
    ".go": "Go",
    ".rb": "Ruby",
    ".php": "PHP",
    ".c": "C",
    ".h": "C",
    ".cpp": "C++",
    ".hpp": "C++",
    ".cc": "C++",
    ".cs": "C#",
    ".rs": "Rust",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".swift": "Swift",
    ".scala": "Scala",
    ".sh": "Shell",
    ".bash": "Shell",
    ".sql": "SQL",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".tf": "Terraform",
    ".dockerfile": "Dockerfile",
    ".html": "HTML",
    ".vue": "Vue",
}

# Directories we never want to walk into: build artifacts, deps, VCS internals.
IGNORED_DIR_NAMES = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", "dist", "build", "target",
    ".next", ".nuxt", "coverage", ".terraform", "bower_components", "egg-info",
    ".idea", ".vscode", ".tox",
}

# Files that are noise for a code-level security review even though they
# have a "code-like" extension (minified/vendored bundles, generated code).
IGNORED_FILENAME_PATTERNS = (
    ".min.js", ".min.css", "-lock.json", ".lock", "_pb2.py", ".g.dart",
)

DEPENDENCY_MANIFESTS = {
    "requirements.txt", "pyproject.toml", "Pipfile", "package.json",
    "package-lock.json", "yarn.lock", "go.mod", "go.sum", "Gemfile",
    "Gemfile.lock", "pom.xml", "build.gradle", "composer.json",
}


def detect_language(file_path: str) -> str:
    ext = os.path.splitext(file_path)[1].lower()
    if os.path.basename(file_path).lower() == "dockerfile":
        return "Dockerfile"
    return EXTENSION_LANGUAGE_MAP.get(ext, "Unknown")


def is_ignored_dir(dirname: str) -> bool:
    return dirname in IGNORED_DIR_NAMES or dirname.endswith(".egg-info")


def is_ignored_file(filename: str) -> bool:
    lower = filename.lower()
    return any(lower.endswith(pat) for pat in IGNORED_FILENAME_PATTERNS)


def is_analyzable_source(file_path: str) -> bool:
    """True for files we want the LLM to read line-by-line for security bugs."""
    ext = os.path.splitext(file_path)[1].lower()
    if os.path.basename(file_path).lower() == "dockerfile":
        return True
    return ext in EXTENSION_LANGUAGE_MAP and ext not in (".yaml", ".yml", ".html")
