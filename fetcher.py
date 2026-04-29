"""
fetcher.py - Threat feed collectors for the CTIA pipeline.

Three independent functions, each talking to one free feed.
Partial failure is acceptable — if OTX is down the pipeline still
processes URLhaus and AbuseIPDB results.
"""

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import requests

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Shared session helpers
# ---------------------------------------------------------------------------

_SESSION = requests.Session()
# Browser-like UA helps avoid 403s from WAFs
_SESSION.headers.update(
    {"User-Agent": "CTIA/1.0 (SOC Threat Intelligence Aggregator; +github.com/ctia)"}
)


def _exponential_backoff(
    attempt: int, base: float = 2.0, max_wait: float = 64.0
) -> None:
    """
    Sleep for 2^attempt seconds (capped at max_wait).
    Used when a feed returns HTTP 429 Too Many Requests.
    """
    wait = min(base**attempt, max_wait)
    logger.warning(
        "Rate-limited — backing off %.0f seconds (attempt %d)", wait, attempt
    )
    time.sleep(wait)


# ---------------------------------------------------------------------------
# OTX (AlienVault Open Threat Exchange)
# ---------------------------------------------------------------------------


def fetch_otx(config: dict) -> list[dict]:
    """
    Pull indicators from OTX pulses modified since yesterday.

    Requires an OTX account (free tier) and key in config.
    URL: GET https://otx.alienvault.com/api/v1/pulses/subscribed

    Returns
    -------
    list[dict]
        Raw indicator dicts extracted from all matching pulses.
        Each dict has keys: indicator, type, created, tags.
    """
    otx_cfg = config.get("apis", {}).get("otx", {})
    api_key = otx_cfg.get("key", "")
    base_url = otx_cfg.get("base_url", "https://otx.alienvault.com")
    lookback_days = int(otx_cfg.get("lookback_days", 1))

    if not api_key or api_key == "PASTE_YOUR_OTX_KEY_HERE":
        logger.warning("OTX API key not configured — skipping feed")
        return []

    # Build the cutoff date in ISO format (OTX expects UTC)
    since = (datetime.now(timezone.utc) - timedelta(days=lookback_days)).strftime(
        "%Y-%m-%dT%H:%M:%S"
    )

    url = f"{base_url}/api/v1/pulses/subscribed"
    headers = {"X-OTX-API-KEY": api_key}
    params: dict = {"modified_since": since, "page": 1, "limit": 100}

    indicators: list[dict] = []
    max_retries = 4

    while True:
        # Paginate through all pulses until there are no more pages
        for attempt in range(max_retries):
            try:
                resp = _SESSION.get(url, headers=headers, params=params, timeout=10)

                if resp.status_code == 429:
                    # Respect OTX rate limits with exponential backoff
                    _exponential_backoff(attempt)
                    continue

                resp.raise_for_status()
                data = resp.json()
                break  # successful response — exit retry loop

            except requests.exceptions.Timeout:
                logger.error("OTX request timed out (attempt %d)", attempt + 1)
                if attempt == max_retries - 1:
                    return indicators
                time.sleep(2**attempt)
            except requests.exceptions.RequestException as exc:
                logger.error("OTX fetch error: %s", exc)
                return indicators
        else:
            # All retries exhausted
            logger.error("OTX: exceeded max retries, returning partial results")
            return indicators

        pulses = data.get("results", [])
        if not pulses:
            break  # no more pages

        for pulse in pulses:
            pulse_tags = pulse.get("tags", [])
            for ind in pulse.get("indicators", []):
                # Enrich each indicator with the pulse's tags for context
                ind_copy = dict(ind)
                if "tags" not in ind_copy or not ind_copy["tags"]:
                    ind_copy["tags"] = pulse_tags
                else:
                    ind_copy["tags"] = list(ind_copy["tags"]) + pulse_tags
                indicators.append(ind_copy)

        # Follow OTX pagination: 'next' field is a full URL or None
        if not data.get("next"):
            break
        params["page"] = params["page"] + 1

    logger.info("OTX: collected %d indicators", len(indicators))
    return indicators


# ---------------------------------------------------------------------------
# URLhaus (abuse.ch)
# ---------------------------------------------------------------------------


def fetch_urlhaus(config: dict) -> list[dict]:
    """
    Pull the 200 most recently reported malicious URLs from URLhaus.

    As of 2025, abuse.ch requires a free Auth-Key header.
    Register at https://auth.abuse.ch/ — it is still free of charge.
    URL: GET https://urlhaus-api.abuse.ch/v1/urls/recent/

    Returns
    -------
    list[dict]
        Each dict contains: url, url_status, threat, tags, date_added.
    """
    endpoint = "https://urlhaus-api.abuse.ch/v1/urls/recent/"

    # Auth-Key is required since late 2024 (free registration at auth.abuse.ch)
    urlhaus_cfg = config.get("apis", {}).get("urlhaus", {})
    auth_key = urlhaus_cfg.get("key", "")

    headers: dict = {}
    if auth_key and auth_key != "PASTE_YOUR_URLHAUS_KEY_HERE":
        headers["Auth-Key"] = auth_key
    else:
        logger.warning(
            "URLhaus Auth-Key not configured — requests may fail. "
            "Register free at https://auth.abuse.ch/"
        )

    for attempt in range(3):
        try:
            resp = _SESSION.get(
                endpoint,
                headers=headers,
                params={"limit": 200},
                timeout=10,
            )
            resp.raise_for_status()
            data = resp.json()

            if data.get("query_status") != "ok":
                logger.warning(
                    "URLhaus returned non-ok status: %s", data.get("query_status")
                )
                return []

            urls = data.get("urls", [])
            # Only keep currently online or recently offline malicious URLs
            result = [u for u in urls if u.get("url_status") in ("online", "offline")]
            logger.info("URLhaus: collected %d URL indicators", len(result))
            return result

        except requests.exceptions.Timeout:
            logger.error("URLhaus request timed out (attempt %d)", attempt + 1)
            time.sleep(2**attempt)
        except requests.exceptions.RequestException as exc:
            logger.error("URLhaus fetch error: %s", exc)
            break

    logger.error("URLhaus: all retries failed, returning empty list")
    return []


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------


def fetch_abuseipdb(config: dict) -> list[dict]:
    """
    Fetch the AbuseIPDB blacklist for IPs with >=90 confidence score.

    Requires a free AbuseIPDB API key.
    URL: GET https://api.abuseipdb.com/api/v2/blacklist

    Returns
    -------
    list[dict]
        Each dict contains: ipAddress, abuseConfidenceScore,
        countryCode, isp, totalReports.
    """
    abuse_cfg = config.get("apis", {}).get("abuseipdb", {})
    api_key = abuse_cfg.get("key", "")
    confidence_min = int(abuse_cfg.get("confidence_min", 90))
    limit = int(abuse_cfg.get("limit", 500))

    if not api_key or api_key == "PASTE_YOUR_ABUSEIPDB_KEY_HERE":
        logger.warning("AbuseIPDB key not configured — skipping feed")
        return []

    url = "https://api.abuseipdb.com/api/v2/blacklist"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"confidenceMinimum": confidence_min, "limit": limit}

    for attempt in range(3):
        try:
            resp = _SESSION.get(url, headers=headers, params=params, timeout=10)

            if resp.status_code == 429:
                _exponential_backoff(attempt)
                continue

            resp.raise_for_status()
            data = resp.json()

            ips = data.get("data", [])
            logger.info("AbuseIPDB: collected %d IP indicators", len(ips))
            return ips

        except requests.exceptions.Timeout:
            logger.error("AbuseIPDB request timed out (attempt %d)", attempt + 1)
            time.sleep(2**attempt)
        except requests.exceptions.RequestException as exc:
            logger.error("AbuseIPDB fetch error: %s", exc)
            break

    logger.error("AbuseIPDB: all retries failed, returning empty list")
    return []


# ---------------------------------------------------------------------------
# Convenience wrapper used by ctia.py run
# ---------------------------------------------------------------------------


def fetch_all_feeds(config: dict) -> dict[str, list[dict]]:
    """
    Run all three collectors and return results keyed by source name.

    Any individual feed failure produces an empty list for that key;
    the pipeline continues with whatever did succeed.
    """
    logger.info("Starting feed collection …")
    results: dict[str, list[dict]] = {}

    for name, func in [
        ("otx", fetch_otx),
        ("urlhaus", fetch_urlhaus),
        ("abuseipdb", fetch_abuseipdb),
    ]:
        try:
            results[name] = func(config)
        except Exception as exc:  # broad catch so one bad feed never kills the run
            logger.error("Unexpected error in %s collector: %s", name, exc)
            results[name] = []

    total = sum(len(v) for v in results.values())
    logger.info(
        "Feed collection complete: %d raw indicators across %d feeds",
        total,
        len(results),
    )
    return results
