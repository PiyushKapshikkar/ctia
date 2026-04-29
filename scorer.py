"""
scorer.py - Severity scoring engine for threat indicators.

Each IOC receives a 1-10 severity score calculated from four
weighted components.  The formula is documented in the README;
the inline comments here explain *why* each weight was chosen.
"""

import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Tag → threat weight mapping
# We treat C2 / ransomware as the most dangerous (direct active threat),
# phishing / botnet as high concern, spam / scanner as lower priority noise.
# ---------------------------------------------------------------------------
_TAG_WEIGHTS: dict[str, float] = {
    # Active C2 infrastructure or ransomware delivery = highest weight
    "c2": 1.5,
    "command-and-control": 1.5,
    "ransomware": 1.5,
    "malware": 1.5,
    "trojan": 1.5,
    "exploit": 1.5,
    # Phishing and botnet activity = meaningful threat, slightly lower weight
    "phishing": 1.0,
    "botnet": 1.0,
    "credential-harvesting": 1.0,
    "infostealer": 1.0,
    # Low-signal noise that still warrants tracking
    "spam": 0.5,
    "scanner": 0.5,
    "brute-force": 0.5,
    "crawler": 0.5,
}


def _tag_component(tags: list[str]) -> float:
    """
    Return the highest tag weight for the given list of tags.

    We take the max rather than summing to prevent a pile of low-signal
    tags from pushing an innocuous IOC into the high-severity bracket.
    Max weight is 1.5 (15% of the 10-point scale).
    """
    score = 0.0
    for tag in tags:
        tag_lower = tag.lower()
        for keyword, weight in _TAG_WEIGHTS.items():
            if keyword in tag_lower:
                score = max(score, weight)
    return score


def _age_component(first_seen_str: str) -> float:
    """
    Return a recency score — newer IOCs are more actionable.

    Fresh IOCs (≤1 day) get full weight because they represent active
    campaigns.  Older IOCs decay in value as infrastructure gets
    taken down or rotated.  Maximum contribution: 2.0 (20% of scale).

    Age buckets:
        ≤ 1 day   → 2.0   (very fresh, high confidence it's active)
        2-7 days  → 1.5   (recent campaign — still worth blocking)
        8-30 days → 1.0   (moderately fresh)
        > 30 days → 0.5   (stale — still useful for baselining)
    """
    now = datetime.now(timezone.utc)

    try:
        # first_seen might include timezone offset or trailing 'Z'
        ts = first_seen_str.replace("Z", "+00:00") if first_seen_str else ""
        dt = datetime.fromisoformat(ts) if ts else now
        # Make timezone-aware if the feed provided a naive timestamp
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        days_old = (now - dt).days
    except (ValueError, AttributeError):
        # Unknown age — assume moderate recency to avoid inflating the score
        days_old = 7

    if days_old <= 1:
        return 2.0
    elif days_old <= 7:
        return 1.5
    elif days_old <= 30:
        return 1.0
    else:
        return 0.5


def calculate_severity(ioc_dict: dict) -> int:
    """
    Compute a 1-10 severity score for an enriched IOC.

    The weighted formula balances four signals:

        Component        Weight   Rationale
        ─────────────────────────────────────────────────────────────────
        VT detection     40 %     Most objective signal — crowd-sourced AV hits
        Multi-source     25 %     Cross-feed confirmation raises confidence
        Recency          20 %     Fresh IOCs are more likely still active
        Threat tags      15 %     Known threat-type boosts actionability
        ─────────────────────────────────────────────────────────────────
        Total           100 %     Mapped to 1-10 integer

    Parameters
    ----------
    ioc_dict:
        Must have: vt_score (0-10 float), sources (list), first_seen
        (ISO str), tags (list).

    Returns
    -------
    int
        Severity in range [1, 10].
    """
    vt_score = float(ioc_dict.get("vt_score") or 0.0)
    sources = ioc_dict.get("sources") or []
    first_seen = ioc_dict.get("first_seen") or ""
    tags = ioc_dict.get("tags") or []

    # --- VT component: 0-4.0 points ----------------------------------------
    # VT score is 0-10 (proportion of malicious detections * 10).
    # We scale it to 40% of our final 10-point scale.
    vt_component = (vt_score / 10.0) * 4.0

    # --- Source component: 0-2.5 points ------------------------------------
    # Seeing the same IOC in multiple independent feeds is strong evidence
    # of a real threat rather than a false positive.
    # Capped at 3 sources (diminishing returns beyond 3 independent sightings).
    source_component = (min(len(sources), 3) / 3.0) * 2.5

    # --- Age component: 0-2.0 points ----------------------------------------
    age_component = _age_component(first_seen)

    # --- Tag component: 0-1.5 points ----------------------------------------
    tag_component = _tag_component(tags)

    raw_score = vt_component + source_component + age_component + tag_component

    # Clamp to [1, 10] — a score below 1 would be misleading (every IOC is
    # *some* risk if it appears in a threat feed at all).
    final = max(1, min(10, round(raw_score)))

    logger.debug(
        "Severity for %s: vt=%.2f src=%.2f age=%.2f tag=%.2f → %d",
        ioc_dict.get("ioc", "?"),
        vt_component,
        source_component,
        age_component,
        tag_component,
        final,
    )

    return final


def score_unenriched(ioc_dict: dict) -> int:
    """
    Compute a best-effort severity score when VT data is unavailable.

    Used for URL-type IOCs (where VT enrichment is skipped) and for
    IOCs whose enrichment failed.  We still factor in sources, age,
    and tags — just without the VT signal.
    """
    # Set vt_score to 0 so the formula degrades gracefully
    proxy = dict(ioc_dict)
    proxy["vt_score"] = 0.0
    return calculate_severity(proxy)
