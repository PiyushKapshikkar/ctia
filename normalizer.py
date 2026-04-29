"""
normalizer.py - Schema mapper and deduplicator for raw feed data.

Every collector returns its own field names; this module converts
them all into the same IOC dict shape before the data touches the DB.
"""

import ipaddress
import logging
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Compiled regexes — compiled once at import time for performance
# ---------------------------------------------------------------------------

# Standard IPv4 — four 0-255 octets
_RE_IP = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}" r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)

# Minimal domain regex: at least one label with letters, then a TLD
_RE_DOMAIN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)" r"+[a-zA-Z]{2,}$"
)

# MD5 = 32 hex chars; SHA-256 = 64 hex chars
_RE_HASH = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{64}$")

# URL starts with http:// or https://
_RE_URL = re.compile(r"^https?://", re.IGNORECASE)

# Private / loopback ranges we must never send to external APIs
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # link-local
    ipaddress.ip_network("100.64.0.0/10"),  # shared address space
]


# ---------------------------------------------------------------------------
# Standard IOC schema (dataclass for type safety)
# ---------------------------------------------------------------------------


@dataclass
class IOC:
    """Canonical representation of a threat indicator."""

    ioc: str
    type: str  # ip | domain | hash | url
    sources: list = field(default_factory=list)
    first_seen: str = ""
    added_at: str = ""
    tags: list = field(default_factory=list)
    raw_severity: int = 0

    def to_dict(self) -> dict:
        """Return a plain dict suitable for DB insertion."""
        return asdict(self)


# ---------------------------------------------------------------------------
# Type detection helpers
# ---------------------------------------------------------------------------


def _is_private_ip(ip_str: str) -> bool:
    """
    Return True if the IP is in a RFC-1918 / loopback / special range.
    We filter these out BEFORE any API call to avoid wasting quota.
    """
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def _detect_type(indicator: str) -> Optional[str]:
    """
    Classify an indicator string as ip / domain / hash / url / None.

    Order matters: URLs checked first so 'http://1.2.3.4' doesn't
    match the IP regex before we know it's a URL.
    """
    value = indicator.strip()

    if _RE_URL.match(value):
        return "url"

    if _RE_HASH.match(value):
        # Determine if 32-char (MD5) or 64-char (SHA-256) — both typed as 'hash'
        return "hash"

    if _RE_IP.match(value):
        if _is_private_ip(value):
            logger.debug("Skipping private IP: %s", value)
            return None
        return "ip"

    if _RE_DOMAIN.match(value) and not _RE_IP.match(value):
        return "domain"

    return None


# ---------------------------------------------------------------------------
# Public normalisation entry point
# ---------------------------------------------------------------------------


def normalize_ioc(raw_dict: dict, source_name: str) -> Optional[dict]:
    """
    Convert a raw feed record into the canonical IOC schema.

    Parameters
    ----------
    raw_dict:
        Arbitrary dict from a feed collector.
    source_name:
        Human-readable feed name ('otx', 'urlhaus', 'abuseipdb').

    Returns
    -------
    dict or None
        None when the record cannot be mapped (bad type, private IP,
        missing indicator value, etc.).
    """
    now_iso = datetime.now(timezone.utc).isoformat()

    # --- Extract the indicator value (each feed uses a different key) -------
    indicator = (
        raw_dict.get("indicator")  # OTX
        or raw_dict.get("url")  # URLhaus
        or raw_dict.get("ipAddress")  # AbuseIPDB
        or raw_dict.get("ioc")  # already-normalised passthrough
    )

    if not indicator:
        logger.debug("normalize_ioc: no indicator found in %s", raw_dict)
        return None

    indicator = str(indicator).strip()

    # --- Determine type -----------------------------------------------------
    ioc_type = _detect_type(indicator)
    if ioc_type is None:
        # Either private IP or unrecognised format
        return None

    # --- Pull feed-specific metadata ----------------------------------------
    # First-seen timestamp: feeds use different field names
    first_seen = (
        raw_dict.get("created")  # OTX pulse date
        or raw_dict.get("date_added")  # URLhaus
        or raw_dict.get("firstReportedAt")  # AbuseIPDB
        or now_iso
    )

    # Tags / threat categories
    raw_tags = raw_dict.get("tags") or []  # OTX / URLhaus list
    if isinstance(raw_tags, str):
        raw_tags = [t.strip() for t in raw_tags.split(",") if t.strip()]

    # OTX also carries a 'type' field that maps to tags (e.g. 'malware')
    otx_type = raw_dict.get("type", "")
    if otx_type and otx_type not in raw_tags:
        raw_tags = list(raw_tags) + [otx_type]

    # URLhaus threat field is a concise tag
    urlhaus_threat = raw_dict.get("threat", "")
    if urlhaus_threat and urlhaus_threat not in raw_tags:
        raw_tags = list(raw_tags) + [urlhaus_threat]

    # Feed-reported confidence / severity (0-100 scale)
    raw_severity = int(
        raw_dict.get("abuseConfidenceScore")  # AbuseIPDB 0-100
        or raw_dict.get("confidence", 0)  # OTX 0-100
        or 0
    )

    ioc_obj = IOC(
        ioc=indicator,
        type=ioc_type,
        sources=[source_name],
        first_seen=str(first_seen),
        added_at=now_iso,
        tags=[str(t).lower() for t in raw_tags if t],
        raw_severity=raw_severity,
    )

    return ioc_obj.to_dict()


# ---------------------------------------------------------------------------
# Deduplication helper
# ---------------------------------------------------------------------------


def deduplicate_iocs(ioc_list: list[dict]) -> list[dict]:
    """
    Remove duplicates *within a single batch* and merge their source lists.

    This is a pre-DB deduplication step.  The DB itself has a UNIQUE
    constraint on the ioc column, but merging sources here gives richer
    records even when they arrive in the same batch run.

    Parameters
    ----------
    ioc_list:
        List of normalised IOC dicts (from normalize_ioc).

    Returns
    -------
    list[dict]
        Deduplicated list with sources merged.
    """
    seen: dict[str, dict] = {}

    for ioc in ioc_list:
        value = ioc.get("ioc")
        if not value:
            continue

        if value not in seen:
            # First occurrence — store a fresh copy
            seen[value] = dict(ioc)
            seen[value]["sources"] = list(ioc.get("sources", []))
            seen[value]["tags"] = list(ioc.get("tags", []))
        else:
            # Merge sources: add any new source not already in the list
            existing_sources = set(seen[value]["sources"])
            for src in ioc.get("sources", []):
                if src not in existing_sources:
                    seen[value]["sources"].append(src)
                    existing_sources.add(src)

            # Merge tags similarly
            existing_tags = set(seen[value]["tags"])
            for tag in ioc.get("tags", []):
                if tag not in existing_tags:
                    seen[value]["tags"].append(tag)
                    existing_tags.add(tag)

            # Keep the highest raw_severity across sources
            if ioc.get("raw_severity", 0) > seen[value].get("raw_severity", 0):
                seen[value]["raw_severity"] = ioc["raw_severity"]

    result = list(seen.values())
    original_count = len(ioc_list)
    dedup_count = len(result)
    if original_count != dedup_count:
        logger.info(
            "Deduplicated %d → %d IOCs (%d merged)",
            original_count,
            dedup_count,
            original_count - dedup_count,
        )

    return result
