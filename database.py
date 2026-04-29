"""
database.py - SQLite persistence layer for the CTIA tool.

All IOC records are stored here; every other module reads/writes
through this class so the schema stays consistent.
"""

import json
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class IOCDatabase:
    """Manages the SQLite database that persists all collected IOCs."""

    # DDL kept here so it travels with the class, not spread across files
    _SCHEMA = """
    CREATE TABLE IF NOT EXISTS iocs (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        ioc          TEXT UNIQUE NOT NULL,
        type         TEXT NOT NULL,
        sources      TEXT,
        first_seen   TEXT,
        added_at     TEXT,
        tags         TEXT,
        raw_severity INTEGER DEFAULT 0,
        severity     INTEGER,
        vt_ratio     TEXT,
        vt_score     REAL,
        country      TEXT,
        asn          TEXT,
        enriched     INTEGER DEFAULT 0,
        reported     INTEGER DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_ioc_value   ON iocs(ioc);
    CREATE INDEX IF NOT EXISTS idx_enriched    ON iocs(enriched);
    CREATE INDEX IF NOT EXISTS idx_added_at    ON iocs(added_at);
    CREATE INDEX IF NOT EXISTS idx_severity    ON iocs(severity);
    """

    def __init__(self, db_path: str | Path) -> None:
        """
        Open (or create) the SQLite database.

        Parameters
        ----------
        db_path:
            File-system path where the .db file lives.
            Parent directories are created automatically.
        """
        self.db_path = Path(db_path)
        # Ensure the data/ directory exists before SQLite tries to open the file
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: Optional[sqlite3.Connection] = None
        self._init_db()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        """Return a thread-local connection with row_factory set."""
        if self._conn is None:
            self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
            # Return rows as dict-like objects for easy access by column name
            self._conn.row_factory = sqlite3.Row
        return self._conn

    def _init_db(self) -> None:
        """Create tables and indexes if they do not already exist."""
        try:
            conn = self._connect()
            conn.executescript(self._SCHEMA)
            conn.commit()
            logger.debug("Database initialised at %s", self.db_path)
        except sqlite3.Error as exc:
            logger.critical("Failed to initialise database: %s", exc)
            raise

    def close(self) -> None:
        """Cleanly close the connection (call before process exit)."""
        if self._conn:
            self._conn.close()
            self._conn = None

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict:
        """Convert a Row to a plain dict and deserialise JSON fields."""
        d = dict(row)
        # sources and tags are stored as JSON strings
        for field in ("sources", "tags"):
            if d.get(field):
                try:
                    d[field] = json.loads(d[field])
                except (json.JSONDecodeError, TypeError):
                    d[field] = []
            else:
                d[field] = []
        return d

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def insert_ioc(self, ioc_dict: dict) -> bool:
        """
        Insert a new IOC or silently ignore if it already exists.

        Returns True when the record was *newly* inserted, False when
        it was already present (duplicate). This distinction is used
        by the pipeline to count new vs. seen IOCs.
        """
        conn = self._connect()
        now = datetime.now(timezone.utc).isoformat()

        try:
            conn.execute(
                """
                INSERT OR IGNORE INTO iocs
                    (ioc, type, sources, first_seen, added_at,
                     tags, raw_severity)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ioc_dict.get("ioc"),
                    ioc_dict.get("type"),
                    json.dumps(ioc_dict.get("sources", [])),
                    ioc_dict.get("first_seen"),
                    ioc_dict.get("added_at", now),
                    json.dumps(ioc_dict.get("tags", [])),
                    ioc_dict.get("raw_severity", 0),
                ),
            )
            conn.commit()
            # rowcount == 0 means INSERT OR IGNORE skipped the row
            was_inserted = conn.execute("SELECT changes() AS c").fetchone()["c"] > 0
            return bool(was_inserted)
        except sqlite3.Error as exc:
            logger.error("insert_ioc failed for %s: %s", ioc_dict.get("ioc"), exc)
            return False

    def get_unenriched(self, limit: int = 50) -> list[dict]:
        """
        Fetch IOCs that have not yet been sent to VirusTotal.

        enriched == 0  →  pending
        enriched == 1  →  done
        enriched == 2  →  failed (we won't retry failed ones)
        """
        conn = self._connect()
        rows = conn.execute(
            "SELECT * FROM iocs WHERE enriched = 0 LIMIT ?", (limit,)
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update_enrichment(self, ioc: str, vt_data: dict) -> None:
        """
        Write VT results (and computed severity) back to the record.

        vt_data keys: vt_ratio, vt_score, country, asn, severity, enriched
        """
        conn = self._connect()
        try:
            conn.execute(
                """
                UPDATE iocs
                SET vt_ratio  = :vt_ratio,
                    vt_score  = :vt_score,
                    country   = :country,
                    asn       = :asn,
                    severity  = :severity,
                    enriched  = :enriched
                WHERE ioc = :ioc
                """,
                {
                    "ioc": ioc,
                    "vt_ratio": vt_data.get("vt_ratio"),
                    "vt_score": vt_data.get("vt_score"),
                    "country": vt_data.get("country"),
                    "asn": vt_data.get("asn"),
                    "severity": vt_data.get("severity"),
                    "enriched": vt_data.get("enriched", 1),
                },
            )
            conn.commit()
        except sqlite3.Error as exc:
            logger.error("update_enrichment failed for %s: %s", ioc, exc)

    def get_for_report(self, date_str: str) -> dict:
        """
        Return IOCs added on *date_str* bucketed by severity tier.

        date_str is expected in YYYY-MM-DD format.
        Buckets:
            high   → severity >= 7
            medium → severity 4-6
            low    → severity 1-3
        """
        conn = self._connect()
        # Filter by the date prefix of the added_at timestamp
        rows = conn.execute(
            """
            SELECT * FROM iocs
            WHERE added_at LIKE ?
            ORDER BY severity DESC
            """,
            (f"{date_str}%",),
        ).fetchall()

        high, medium, low = [], [], []
        for row in rows:
            d = self._row_to_dict(row)
            sev = d.get("severity") or 0
            if sev >= 7:
                high.append(d)
            elif sev >= 4:
                medium.append(d)
            else:
                low.append(d)

        return {"high": high, "medium": medium, "low": low}

    def get_all_for_report(self) -> list[dict]:
        """Return every IOC ordered by severity for JSON export."""
        conn = self._connect()
        rows = conn.execute("SELECT * FROM iocs ORDER BY severity DESC").fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_stats(self) -> dict:
        """
        Aggregate statistics used by `ctia.py stats` subcommand.

        Returns total count, breakdown by type, and breakdown by source.
        """
        conn = self._connect()

        total = conn.execute("SELECT COUNT(*) AS c FROM iocs").fetchone()["c"]

        # Count per IOC type
        type_rows = conn.execute(
            "SELECT type, COUNT(*) AS c FROM iocs GROUP BY type"
        ).fetchall()
        by_type = {r["type"]: r["c"] for r in type_rows}

        # Sources are stored as JSON arrays, so we must unpack them in Python
        all_sources_rows = conn.execute("SELECT sources FROM iocs").fetchall()
        by_source: dict[str, int] = {}
        for row in all_sources_rows:
            try:
                sources = json.loads(row["sources"] or "[]")
            except (json.JSONDecodeError, TypeError):
                sources = []
            for src in sources:
                by_source[src] = by_source.get(src, 0) + 1

        # Daily counts for the last 7 days
        daily_rows = conn.execute("""
            SELECT substr(added_at, 1, 10) AS day, COUNT(*) AS c
            FROM iocs
            GROUP BY day
            ORDER BY day DESC
            LIMIT 7
            """).fetchall()
        daily = {r["day"]: r["c"] for r in daily_rows}

        return {
            "total": total,
            "by_type": by_type,
            "by_source": by_source,
            "daily": daily,
        }

    def mark_reported(self, ioc_list: list[str]) -> None:
        """
        Flag records as reported so we can avoid duplicating them
        in subsequent runs or exports.
        """
        if not ioc_list:
            return
        conn = self._connect()
        placeholders = ",".join("?" * len(ioc_list))
        try:
            conn.execute(
                f"UPDATE iocs SET reported = 1 WHERE ioc IN ({placeholders})",
                ioc_list,
            )
            conn.commit()
        except sqlite3.Error as exc:
            logger.error("mark_reported failed: %s", exc)

    def get_by_ioc(self, ioc_value: str) -> Optional[dict]:
        """Look up a single IOC by its indicator string."""
        conn = self._connect()
        row = conn.execute("SELECT * FROM iocs WHERE ioc = ?", (ioc_value,)).fetchone()
        return self._row_to_dict(row) if row else None

    def count_enriched_today(self) -> int:
        """
        Count how many IOCs we have already sent to VT today.
        Used to enforce the daily API quota guard in enricher.py.
        """
        today = datetime.now(timezone.utc).date().isoformat()
        conn = self._connect()
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM iocs WHERE enriched = 1 AND added_at LIKE ?",
            (f"{today}%",),
        ).fetchone()
        return row["c"] if row else 0
