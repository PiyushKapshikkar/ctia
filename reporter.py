"""
reporter.py - HTML and JSON report generator for the CTIA pipeline.

Reads enriched IOCs from the database and renders them into:
  1. A human-readable HTML report (saved to reports/YYYY-MM-DD.html)
  2. A machine-readable JSON snapshot (reports/latest.json) for SIEM ingest
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

logger = logging.getLogger(__name__)


def generate_json(ioc_data: dict) -> dict:
    """
    Build the SIEM-ingestible JSON structure from bucketed IOC data.

    Parameters
    ----------
    ioc_data:
        Dict returned by db.get_for_report() with keys high/medium/low.

    Returns
    -------
    dict
        Structured report with metadata, summary counts, and full IOC list.
    """
    now = datetime.now(timezone.utc).isoformat()
    today = datetime.now(timezone.utc).date().isoformat()

    all_iocs = (
        ioc_data.get("high", []) + ioc_data.get("medium", []) + ioc_data.get("low", [])
    )

    # Aggregate source counts
    by_source: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for ioc in all_iocs:
        ioc_type = ioc.get("type", "unknown")
        by_type[ioc_type] = by_type.get(ioc_type, 0) + 1
        for src in ioc.get("sources") or []:
            by_source[src] = by_source.get(src, 0) + 1

    return {
        "generated_at": now,
        "date": today,
        "summary": {
            "total": len(all_iocs),
            "high": len(ioc_data.get("high", [])),
            "medium": len(ioc_data.get("medium", [])),
            "low": len(ioc_data.get("low", [])),
            "by_type": by_type,
            "by_source": by_source,
        },
        "iocs": all_iocs,
    }


def generate_report(db, config: dict, date_str: Optional[str] = None) -> Path:
    """
    Render the full HTML + JSON daily report.

    Steps:
      1. Resolve the target date (today if not specified).
      2. Pull IOCs from the DB for that date (bucketed by severity).
      3. Render the Jinja2 HTML template.
      4. Write HTML to reports/<date>.html.
      5. Write JSON to reports/latest.json.
      6. Mark all included IOCs as reported in the DB.
      7. Return the path to the HTML file.

    Parameters
    ----------
    db:
        Open IOCDatabase instance.
    config:
        Loaded config.yaml dict.
    date_str:
        ISO date string (YYYY-MM-DD).  Defaults to today (UTC).

    Returns
    -------
    Path
        Absolute path to the generated HTML report.
    """
    if date_str is None:
        date_str = datetime.now(timezone.utc).date().isoformat()

    report_dir = Path(config.get("settings", {}).get("report_dir", "reports"))
    report_dir.mkdir(parents=True, exist_ok=True)

    # Locate the templates directory relative to this file
    template_dir = Path(__file__).parent / "templates"

    # Pull and bucket the IOCs
    ioc_data = db.get_for_report(date_str)

    # Build the JSON payload (used both for file output and template context)
    json_payload = generate_json(ioc_data)

    # --- HTML report via Jinja2 -------------------------------------------
    try:
        env = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(["html"]),
        )
        template = env.get_template("report.html")

        html_content = template.render(
            date=date_str,
            generated_at=json_payload["generated_at"],
            summary=json_payload["summary"],
            high_iocs=ioc_data.get("high", []),
            medium_iocs=ioc_data.get("medium", []),
            low_iocs=ioc_data.get("low", []),
            all_iocs=json_payload["iocs"],
        )

        html_path = report_dir / f"{date_str}.html"
        html_path.write_text(html_content, encoding="utf-8")
        logger.info("HTML report saved to %s", html_path)

    except Exception as exc:
        logger.error("HTML report generation failed: %s", exc)
        raise

    # --- JSON snapshot for SIEM ingest ------------------------------------
    json_path = report_dir / "latest.json"
    try:
        json_path.write_text(
            json.dumps(json_payload, indent=2, default=str), encoding="utf-8"
        )
        logger.info("JSON snapshot saved to %s", json_path)
    except OSError as exc:
        logger.error("Failed to write JSON report: %s", exc)

    # Mark reported IOCs so subsequent runs skip them in aggregate queries
    all_ioc_values = [i["ioc"] for i in json_payload["iocs"] if i.get("ioc")]
    db.mark_reported(all_ioc_values)

    return html_path
