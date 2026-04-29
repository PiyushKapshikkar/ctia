"""
enricher.py - VirusTotal enrichment for individual IOCs.

VT free tier allows 4 requests/minute and ~500/day.
This module is deliberately conservative to avoid hitting those limits;
the rate-limit logic is explained inline.
"""

import logging
import time
from datetime import datetime, timezone
from typing import Optional

import requests

from scorer import calculate_severity

logger = logging.getLogger(__name__)

# VirusTotal v3 API base URL
_VT_BASE = "https://www.virustotal.com/api/v3"

# Seconds to sleep between *every* VT call — 15 s ≈ 4 req/min on the free tier.
# We sleep BEFORE looking at the response so the rate window is always respected
# even if a call fails and we retry.
_INTER_REQUEST_SLEEP = 15

# When VT returns 429, back off for a full minute before retrying once.
# Retrying sooner than 60 s on a 429 just burns another request without result.
_RATE_LIMIT_SLEEP = 65


def _vt_headers(config: dict) -> dict:
    """Build the Authorization header required by the VT API."""
    key = config.get("apis", {}).get("virustotal", {}).get("key", "")
    return {"x-apikey": key, "Accept": "application/json"}


def _extract_stats(attributes: dict) -> tuple[Optional[str], Optional[float]]:
    """
    Pull the analysis stats from VT attributes and compute the ratio/score.

    Returns
    -------
    (vt_ratio, vt_score) or (None, None) if data is unavailable.

    vt_ratio  → "malicious/total_engines"  e.g. "52/94"
    vt_score  → malicious engines as 0-10 float rounded to 1 decimal
    """
    stats = attributes.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    undetected = stats.get("undetected", 0)
    harmless = stats.get("harmless", 0)

    total = malicious + undetected + harmless
    if total == 0:
        return None, None

    vt_ratio = f"{malicious}/{total}"
    # Normalise to 0-10 to feed into the scoring engine
    vt_score = round((malicious / total) * 10, 1)
    return vt_ratio, vt_score


def enrich_ioc(ioc_dict: dict, config: dict) -> Optional[dict]:
    """
    Query VirusTotal for a single IOC and return enrichment data.

    Parameters
    ----------
    ioc_dict:
        A normalised IOC dict with at least 'ioc' and 'type' keys.
    config:
        Loaded config.yaml dict.

    Returns
    -------
    dict or None
        On success: {vt_ratio, vt_score, country, asn, severity, enriched}
        On failure: {enriched: 2}  so the caller can mark the DB record.

    IOC type → VT endpoint mapping:
        ip     → /api/v3/ip_addresses/{ip}
        domain → /api/v3/domains/{domain}
        hash   → /api/v3/files/{hash}
        url    → skipped (URLhaus already provides context; quota saved)
    """
    ioc_value = ioc_dict.get("ioc", "")
    ioc_type = ioc_dict.get("type", "")

    # URLs get enrichment skipped — URLhaus threat field is sufficient and
    # VT URL lookups require a separate submission step on the free tier.
    if ioc_type == "url":
        logger.debug("Skipping VT enrichment for URL %s", ioc_value)
        return {
            "enriched": 1,
            "vt_ratio": None,
            "vt_score": None,
            "country": None,
            "asn": None,
            "severity": None,
        }

    vt_key = config.get("apis", {}).get("virustotal", {}).get("key", "")
    if not vt_key or vt_key == "PASTE_YOUR_VT_KEY_HERE":
        logger.warning("VT key not configured — skipping enrichment for %s", ioc_value)
        return {"enriched": 2}

    # Route to the correct VT v3 endpoint based on IOC type
    if ioc_type == "ip":
        endpoint = f"{_VT_BASE}/ip_addresses/{ioc_value}"
    elif ioc_type == "domain":
        endpoint = f"{_VT_BASE}/domains/{ioc_value}"
    elif ioc_type == "hash":
        endpoint = f"{_VT_BASE}/files/{ioc_value}"
    else:
        logger.warning("Unknown IOC type '%s' for %s — skipping", ioc_type, ioc_value)
        return {"enriched": 2}

    headers = _vt_headers(config)

    # Sleep before the request so we stay within 4 req/min regardless of
    # what happened with the previous call (success, error, or cached hit).
    time.sleep(_INTER_REQUEST_SLEEP)

    for attempt in range(2):  # one retry after a 429
        try:
            resp = requests.get(endpoint, headers=headers, timeout=10)

            if resp.status_code == 429:
                # VT returned Too Many Requests — sleep a full minute then
                # retry exactly once.  A second 429 means we've hit the daily
                # cap and should stop calling the API entirely for this run.
                if attempt == 0:
                    logger.warning(
                        "VT 429 for %s — sleeping %d s then retrying",
                        ioc_value,
                        _RATE_LIMIT_SLEEP,
                    )
                    time.sleep(_RATE_LIMIT_SLEEP)
                    continue
                else:
                    logger.error("VT 429 persists for %s — daily limit hit?", ioc_value)
                    return {"enriched": 2}

            if resp.status_code == 404:
                # VT has no record of this IOC — not necessarily clean, just unknown
                logger.debug("VT 404: %s not in VT database", ioc_value)
                return {
                    "enriched": 1,
                    "vt_ratio": "0/0",
                    "vt_score": 0.0,
                    "country": None,
                    "asn": None,
                    "severity": calculate_severity(ioc_dict),
                }

            resp.raise_for_status()
            data = resp.json()
            break  # successful response — exit retry loop

        except requests.exceptions.Timeout:
            logger.error(
                "VT request timed out for %s (attempt %d)", ioc_value, attempt + 1
            )
            if attempt == 1:
                return {"enriched": 2}
            time.sleep(5)
        except requests.exceptions.RequestException as exc:
            logger.error("VT request error for %s: %s", ioc_value, exc)
            return {"enriched": 2}
    else:
        return {"enriched": 2}

    # --- Parse the response -----------------------------------------------
    attributes = data.get("data", {}).get("attributes", {})
    vt_ratio, vt_score = _extract_stats(attributes)

    # country and ASN are only present on IP lookups
    country = attributes.get("country")
    asn_num = attributes.get("asn")
    as_owner = attributes.get("as_owner", "")
    asn = f"AS{asn_num} {as_owner}".strip() if asn_num else None

    # Merge VT data into the IOC dict for scoring
    enriched_ioc = dict(ioc_dict)
    enriched_ioc["vt_score"] = vt_score or 0.0
    enriched_ioc["vt_ratio"] = vt_ratio
    enriched_ioc["country"] = country
    enriched_ioc["asn"] = asn

    severity = calculate_severity(enriched_ioc)

    logger.debug(
        "VT enrichment for %s: ratio=%s score=%.1f severity=%d",
        ioc_value,
        vt_ratio,
        vt_score or 0.0,
        severity,
    )

    return {
        "enriched": 1,
        "vt_ratio": vt_ratio,
        "vt_score": vt_score,
        "country": country,
        "asn": asn,
        "severity": severity,
    }


def enrich_batch(db, config: dict, limit: int = 50) -> int:
    """
    Enrich up to *limit* unenriched IOCs and update the DB after each one.

    Shows a Rich progress bar on the console so the analyst can see
    live progress without reading log files.

    Parameters
    ----------
    db:
        An open IOCDatabase instance.
    config:
        Loaded config.yaml dict.
    limit:
        Maximum number of IOCs to enrich in this run.

    Returns
    -------
    int
        Count of successfully enriched IOCs.
    """
    from rich.progress import (
        BarColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeElapsedColumn,
    )

    # Guard: if we've already hit the daily VT limit, don't waste any quota
    daily_limit = config.get("apis", {}).get("virustotal", {}).get("daily_limit", 500)
    enriched_today = db.count_enriched_today()
    if enriched_today >= daily_limit:
        logger.warning(
            "Daily VT quota reached (%d/%d) — skipping enrichment batch",
            enriched_today,
            daily_limit,
        )
        return 0

    # Adjust limit so we don't overshoot the daily cap
    remaining = min(limit, daily_limit - enriched_today)
    iocs = db.get_unenriched(limit=remaining)

    if not iocs:
        logger.info("No unenriched IOCs to process")
        return 0

    success_count = 0

    with Progress(
        SpinnerColumn(),
        TextColumn("[cyan]Enriching IOCs via VirusTotal[/cyan]"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
    ) as progress:
        task = progress.add_task("enriching", total=len(iocs))

        for ioc_dict in iocs:
            ioc_value = ioc_dict.get("ioc", "")
            vt_data = enrich_ioc(ioc_dict, config)

            if vt_data:
                db.update_enrichment(ioc_value, vt_data)
                if vt_data.get("enriched") == 1:
                    success_count += 1
            else:
                # None return means a hard error — mark as failed so we skip it next run
                db.update_enrichment(ioc_value, {"enriched": 2})

            progress.advance(task)

    logger.info("Enrichment batch complete: %d/%d succeeded", success_count, len(iocs))
    return success_count
