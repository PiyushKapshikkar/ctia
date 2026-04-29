"""
ctia.py - CLI entry point for the Automated Threat Intelligence Aggregator.

Usage:
    python ctia.py run                          Full pipeline run
    python ctia.py lookup --type ip --ioc X    Single IOC lookup
    python ctia.py stats                        Database statistics
"""

import argparse
import io
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

# Force UTF-8 on Windows so Rich never hits the cp1252 codec when writing
# Unicode characters to the terminal.
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
if sys.stderr.encoding and sys.stderr.encoding.lower() != "utf-8":
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

# force_terminal=True keeps Rich in ANSI mode and avoids the legacy
# Windows renderer that routes text through the cp1252 Win32 console.
console = Console(force_terminal=True, highlight=False)


# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------


def setup_logging(config: dict) -> None:
    """
    Initialise Python logging with file + console handlers.

    File handler writes to logs/ctia.log; console handler uses Rich's
    stderr stream so it doesn't pollute stdout-based output.
    """
    log_dir = Path(config.get("settings", {}).get("log_dir", "logs"))
    log_dir.mkdir(parents=True, exist_ok=True)

    log_level_str = config.get("settings", {}).get("log_level", "INFO")
    log_level = getattr(logging, log_level_str.upper(), logging.INFO)

    log_file = log_dir / "ctia.log"

    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.FileHandler(log_file, encoding="utf-8"),
            logging.StreamHandler(sys.stderr),
        ],
    )
    logging.getLogger("urllib3").setLevel(logging.WARNING)


# ---------------------------------------------------------------------------
# Config loader
# ---------------------------------------------------------------------------


def load_config(config_path: str = "config.yaml") -> dict:
    """
    Load and return the YAML configuration file.

    Exits with a helpful message if the file is missing so the user
    knows they need to copy config.yaml from the template.
    """
    path = Path(config_path)
    if not path.exists():
        console.print(
            Panel(
                f"[bold red]config.yaml not found at '{config_path}'.[/bold red]\n\n"
                "Copy the template and fill in your API keys:\n"
                "  [cyan]cp config.yaml.example config.yaml[/cyan]\n"
                "  (or just rename the existing config.yaml template)",
                title="[!] Configuration Missing",
                border_style="red",
            )
        )
        sys.exit(1)

    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


# ---------------------------------------------------------------------------
# Subcommand: run
# ---------------------------------------------------------------------------


def cmd_run(args: argparse.Namespace, config: dict) -> None:
    """
    Execute the full CTIA pipeline:
      fetch → normalise → deduplicate → insert → enrich → report
    """
    from database import IOCDatabase
    from enricher import enrich_batch
    from fetcher import fetch_all_feeds
    from normalizer import deduplicate_iocs, normalize_ioc
    from reporter import generate_report

    logger = logging.getLogger(__name__)

    console.print(
        Panel.fit(
            "[bold cyan][ CTIA ] Automated Threat Intelligence Aggregator[/bold cyan]\n"
            f"[dim]Run started at {datetime.now(timezone.utc).isoformat()}[/dim]",
            border_style="cyan",
        )
    )

    # 1. Database
    db_path = config.get("settings", {}).get("db_path", "data/iocs.db")
    db = IOCDatabase(db_path)

    # 2. Fetch feeds
    console.print("\n[bold]Phase 1/5[/bold] -- [cyan]Fetching threat feeds...[/cyan]")
    raw_feeds = fetch_all_feeds(config)
    total_raw = sum(len(v) for v in raw_feeds.values())
    console.print(f"  [+] Collected [bold]{total_raw}[/bold] raw indicators")

    # 3. Normalise
    console.print("\n[bold]Phase 2/5[/bold] -- [cyan]Normalising indicators...[/cyan]")
    normalised: list[dict] = []
    for source_name, raw_list in raw_feeds.items():
        for raw in raw_list:
            ioc = normalize_ioc(raw, source_name)
            if ioc:
                normalised.append(ioc)
    console.print(f"  [+] Normalised [bold]{len(normalised)}[/bold] valid IOCs")

    # 4. Deduplicate
    console.print("\n[bold]Phase 3/5[/bold] -- [cyan]Deduplicating...[/cyan]")
    deduped = deduplicate_iocs(normalised)
    console.print(f"  [+] [bold]{len(deduped)}[/bold] unique IOCs after deduplication")

    # 5. Insert into DB
    console.print("\n[bold]Phase 4/5[/bold] -- [cyan]Inserting into database...[/cyan]")
    new_count = 0
    dupe_count = 0
    for ioc in deduped:
        if db.insert_ioc(ioc):
            new_count += 1
        else:
            dupe_count += 1
    console.print(
        f"  [+] [bold green]{new_count}[/bold green] new IOCs inserted  "
        f"[dim]{dupe_count} already in DB[/dim]"
    )

    # 6. Enrich via VirusTotal
    console.print("\n[bold]Phase 5/5[/bold] -- [cyan]Enriching via VirusTotal...[/cyan]")
    enriched_count = enrich_batch(db, config, limit=50)
    console.print(f"  [+] [bold]{enriched_count}[/bold] IOCs enriched")

    # 7. Generate report
    console.print("\n[cyan]Generating daily report...[/cyan]")
    report_path = generate_report(db, config)
    db.close()

    # Summary table
    stats = _build_summary_table(new_count, dupe_count, enriched_count, report_path)
    console.print("\n")
    console.print(stats)
    console.print(
        f"\n[bold green][OK] Report saved to:[/bold green] [underline]{report_path}[/underline]"
    )


def _build_summary_table(
    new: int, dupes: int, enriched: int, report_path: Path
) -> Table:
    """Build the Rich summary table printed at the end of a run."""
    t = Table(title="Run Summary", box=box.ROUNDED, border_style="cyan")
    t.add_column("Metric", style="dim")
    t.add_column("Value", style="bold")
    t.add_row("New IOCs inserted", str(new))
    t.add_row("Duplicates skipped", str(dupes))
    t.add_row("IOCs enriched (VT)", str(enriched))
    t.add_row("Report location", str(report_path))
    return t


# ---------------------------------------------------------------------------
# Subcommand: lookup
# ---------------------------------------------------------------------------


def cmd_lookup(args: argparse.Namespace, config: dict) -> None:
    """
    Look up a single IOC in the local DB, falling back to a live VT query.
    """
    from database import IOCDatabase
    from enricher import enrich_ioc
    from scorer import calculate_severity

    db_path = config.get("settings", {}).get("db_path", "data/iocs.db")
    db = IOCDatabase(db_path)

    ioc_value = args.ioc
    ioc_type = args.type

    console.print(
        f"\n[cyan]Looking up[/cyan] [bold]{ioc_value}[/bold] (type: {ioc_type})..."
    )

    # Try the local DB first — no API call needed if we already have it
    record = db.get_by_ioc(ioc_value)

    if record:
        console.print("[dim]  Source: local database[/dim]")
    else:
        console.print("[dim]  Not in local DB -- querying VirusTotal...[/dim]")
        dummy = {
            "ioc": ioc_value,
            "type": ioc_type,
            "sources": [],
            "tags": [],
            "first_seen": datetime.now(timezone.utc).isoformat(),
            "raw_severity": 0,
        }
        vt_data = enrich_ioc(dummy, config)
        if vt_data:
            dummy.update(vt_data)
            dummy["severity"] = calculate_severity(dummy)
            record = dummy
        else:
            console.print("[red]VT lookup failed or key not configured.[/red]")
            db.close()
            return

    db.close()
    _print_ioc_table(record)


def _print_ioc_table(ioc: dict) -> None:
    """Render a single IOC's fields as a Rich table."""
    t = Table(box=box.ROUNDED, border_style="cyan", show_header=False)
    t.add_column("Field", style="dim", width=20)
    t.add_column("Value")

    sev = ioc.get("severity") or 0
    sev_color = "red" if sev >= 7 else ("yellow" if sev >= 4 else "green")
    sev_str = f"[bold {sev_color}]{sev}[/bold {sev_color}]"

    t.add_row("IOC", str(ioc.get("ioc", "?")))
    t.add_row("Type", str(ioc.get("type", "?")))
    t.add_row("Severity", sev_str)
    t.add_row("VT Ratio", str(ioc.get("vt_ratio") or "N/A"))
    t.add_row("VT Score", str(ioc.get("vt_score") or "N/A"))
    t.add_row("Country", str(ioc.get("country") or "N/A"))
    t.add_row("ASN", str(ioc.get("asn") or "N/A"))
    t.add_row("Sources", ", ".join(ioc.get("sources") or []) or "N/A")
    t.add_row("Tags", ", ".join(ioc.get("tags") or []) or "N/A")
    t.add_row("First Seen", str((ioc.get("first_seen") or "")[:10] or "N/A"))
    t.add_row("Added At", str((ioc.get("added_at") or "")[:19] or "N/A"))
    t.add_row("Enriched", "[green]YES[/green]" if ioc.get("enriched") == 1 else "[red]NO[/red]")
    console.print(t)


# ---------------------------------------------------------------------------
# Subcommand: stats
# ---------------------------------------------------------------------------


def cmd_stats(args: argparse.Namespace, config: dict) -> None:
    """Print database statistics: totals, by-type, by-source, daily counts."""
    from database import IOCDatabase

    db_path = config.get("settings", {}).get("db_path", "data/iocs.db")
    db = IOCDatabase(db_path)
    stats = db.get_stats()
    db.close()

    console.print(
        Panel.fit(
            f"[bold]Total IOCs in database:[/bold] [cyan]{stats['total']}[/cyan]",
            title="[ CTIA Statistics ]",
            border_style="cyan",
        )
    )

    # By type
    type_table = Table("Type", "Count", box=box.SIMPLE, title="By IOC Type")
    for ioc_type, count in sorted(stats["by_type"].items()):
        type_table.add_row(ioc_type, str(count))
    console.print(type_table)

    # By source
    src_table = Table("Source", "Count", box=box.SIMPLE, title="By Feed Source")
    for src, count in sorted(stats["by_source"].items(), key=lambda x: -x[1]):
        src_table.add_row(src, str(count))
    console.print(src_table)

    # Last 7 days
    daily_table = Table("Date", "IOCs Added", box=box.SIMPLE, title="Last 7 Days")
    for day, count in sorted(stats["daily"].items(), reverse=True):
        daily_table.add_row(day, str(count))
    console.print(daily_table)


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Construct and return the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="ctia",
        description=(
            "CTIA — Automated Threat Intelligence Aggregator\n"
            "A SOC analyst tool for collecting, enriching, and reporting on IOCs."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python ctia.py run\n"
            "  python ctia.py lookup --type ip --ioc 185.220.101.47\n"
            "  python ctia.py lookup --type domain --ioc evil.example.com\n"
            "  python ctia.py stats\n"
        ),
    )
    parser.add_argument(
        "--config",
        default="config.yaml",
        metavar="PATH",
        help="Path to config.yaml (default: config.yaml)",
    )

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    # run
    run_p = sub.add_parser("run", help="Execute the full CTI pipeline")
    run_p.set_defaults(func=cmd_run)

    # lookup
    lookup_p = sub.add_parser("lookup", help="Look up a single IOC")
    lookup_p.add_argument(
        "--type",
        required=True,
        choices=["ip", "domain", "hash", "url"],
        help="IOC type",
    )
    lookup_p.add_argument("--ioc", required=True, metavar="VALUE", help="IOC value")
    lookup_p.set_defaults(func=cmd_lookup)

    # stats
    stats_p = sub.add_parser("stats", help="Show database statistics")
    stats_p.set_defaults(func=cmd_stats)

    return parser


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    """Parse arguments, load config, and dispatch to the correct subcommand."""
    parser = build_parser()
    args = parser.parse_args()

    config = load_config(args.config)
    setup_logging(config)

    # Dispatch to the subcommand function registered via set_defaults
    args.func(args, config)


if __name__ == "__main__":
    main()
