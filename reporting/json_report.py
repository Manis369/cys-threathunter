"""Machine-readable JSON report writer -- suitable for CI pipelines,
dashboards, or feeding into a ticketing system."""
from __future__ import annotations

import json
import os

from models.schemas import ScanReport


def write_json_report(report: ScanReport, output_dir: str, filename: str = "scan_report.json") -> str:
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, filename)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(json.loads(report.model_dump_json()), f, indent=2, sort_keys=False)
    return path
