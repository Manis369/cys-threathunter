"""Consistent, readable logging setup shared by the CLI and pipeline."""
from __future__ import annotations

import logging


def setup_logging(level: str = "INFO") -> None:
    try:
        from rich.logging import RichHandler

        logging.basicConfig(
            level=level.upper(),
            format="%(message)s",
            datefmt="[%X]",
            handlers=[RichHandler(rich_tracebacks=True, show_path=False)],
        )
    except ImportError:
        logging.basicConfig(
            level=level.upper(),
            format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        )

    # Quiet down noisy third-party loggers a bit.
    for noisy in ("httpx", "httpcore", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
