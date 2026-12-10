"""Report generation: JSON, text, HTML and CSV."""
from __future__ import annotations

import csv
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Union

from .html import format_report_html
from .recommendations import build_recommendations
from .text import format_report_text

OUTPUT_FORMATS = ("text", "html", "csv", "all")


def export_csv(results: Dict, filename: Union[str, Path]) -> None:
    """Write the findings to a CSV file."""
    with open(filename, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["Severity", "Category", "Finding"])
        writer.writeheader()
        for finding in results.get("findings", []):
            writer.writerow(
                {
                    "Severity": finding.get("severity", "INFO"),
                    "Category": finding.get("category", "Unknown"),
                    "Finding": finding.get("finding", "No details"),
                }
            )


def report_basename(target: str, now: Optional[datetime] = None) -> str:
    """File name stem for a report: safe on every platform."""
    safe = re.sub(r"[^A-Za-z0-9-]+", "_", target).strip("_") or "target"
    timestamp = (now or datetime.now()).strftime("%Y%m%d_%H%M%S")
    return f"recon_{safe}_{timestamp}"


def save_report(
    results: Dict,
    output_format: str = "text",
    output_dir: Union[str, Path] = ".",
    base_filename: Optional[str] = None,
) -> List[Path]:
    """Save the raw JSON plus the requested report formats. Returns the files written."""
    if output_format not in OUTPUT_FORMATS:
        raise ValueError(f"Unknown output format: {output_format}")

    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    base = directory / (base_filename or report_basename(str(results.get("target", "target"))))
    written: List[Path] = []

    json_path = base.with_name(base.name + ".json")
    json_path.write_text(json.dumps(results, default=str, indent=2), encoding="utf-8")
    written.append(json_path)

    if output_format in ("text", "all"):
        path = base.with_name(base.name + ".txt")
        path.write_text(format_report_text(results), encoding="utf-8")
        written.append(path)
    if output_format in ("html", "all"):
        path = base.with_name(base.name + ".html")
        path.write_text(format_report_html(results), encoding="utf-8")
        written.append(path)
    if output_format in ("csv", "all"):
        path = base.with_name(base.name + "_findings.csv")
        export_csv(results, path)
        written.append(path)
    return written


__all__ = [
    "OUTPUT_FORMATS",
    "build_recommendations",
    "export_csv",
    "format_report_html",
    "format_report_text",
    "report_basename",
    "save_report",
]
