"""Exploit-likelihood scoring.

The score is deliberately multiplicative: an unavailable prediction (EPSS)
should not be rescued by a KEV flag, and a critical asset multiplies the whole
estimate. Every input component is returned beside the score so a consumer can
challenge the number instead of trusting it.
"""

from __future__ import annotations

import math


MAX_PRIORITIZE_CVES = 50


def score(epss, kev, exploit, asset_criticality: float = 1.0) -> float:
    """Compute ``epss * (1 + 0.5*kev) * (1 + 0.3*exploit) * criticality``.

    ``kev`` and ``exploit`` are booleans or 0/1. ``epss`` must be a probability
    in ``[0, 1]``; ``asset_criticality`` must be non-negative.
    """
    probability = float(epss)
    criticality = float(asset_criticality)
    if not math.isfinite(probability) or not 0.0 <= probability <= 1.0:
        raise ValueError("epss must be a probability between 0 and 1")
    if not math.isfinite(criticality) or criticality < 0.0:
        raise ValueError("asset_criticality must be a non-negative number")

    kev_flag = 1 if kev else 0
    exploit_flag = 1 if exploit else 0
    result = probability * (1 + 0.5 * kev_flag) * (1 + 0.3 * exploit_flag) * criticality
    if not math.isfinite(result):
        raise ValueError("score is not finite")
    return result


def prioritize(rows, asset_criticality: float | None = None) -> list[dict]:
    """Score rows and sort them descending, ties by CVE id.

    Each row must carry ``cve`` and may carry ``epss``, ``kev``, ``exploit`` and
    its own ``asset_criticality``. Missing components count as zero, except the
    asset criticality, which defaults to one.
    """
    ranked = []
    for row in rows:
        item = dict(row)
        criticality = item.get("asset_criticality")
        if criticality is None:
            criticality = 1.0 if asset_criticality is None else asset_criticality
        probability = item.get("epss")
        probability = 0.0 if probability is None else float(probability)
        kev_flag = 1 if item.get("kev") else 0
        exploit_flag = 1 if item.get("exploit") else 0

        item["epss"] = probability
        item["kev"] = kev_flag
        item["exploit"] = exploit_flag
        item["asset_criticality"] = float(criticality)
        item["score"] = score(probability, kev_flag, exploit_flag, criticality)
        ranked.append(item)

    ranked.sort(key=lambda item: (-item["score"], str(item.get("cve", ""))))
    return ranked
