"""Trust score calculation."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class ScoreComponent:
    name: str
    score: int
    max: int
    status: str
    reason: str
    category: str = "core"

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def calculate_trust_score(
    score: int,
    max_score: int,
    optional_score: int,
    optional_max_score: int,
    skipped_checks: list[dict[str, Any]],
    blacklist_hits: list[dict[str, Any]],
    score_components: list[ScoreComponent | dict[str, Any]] | None = None,
) -> dict[str, Any]:
    pct = (score / max_score * 100) if max_score else 0
    rating = "NO CONFIABLE"
    if pct >= 80:
        rating = "MUY CONFIABLE"
    elif pct >= 65:
        rating = "CONFIABLE"
    elif pct >= 50:
        rating = "MODERADO"
    elif pct >= 35:
        rating = "POCO CONFIABLE"

    critical_blacklist = any(
        hit.get("severity") == "critical" for hit in blacklist_hits
    )
    verdict = "PELIGROSA" if critical_blacklist else rating
    if critical_blacklist:
        rating = "PELIGROSA"
    breakdown = [
        component.as_dict() if isinstance(component, ScoreComponent) else dict(component)
        for component in (score_components or [])
    ]

    return {
        "score_version": 2,
        "score": score,
        "max": max_score,
        "percentage": round(pct, 1),
        "rating": rating,
        "verdict": verdict,
        "blacklisted": critical_blacklist,
        "blacklist_hits": list(blacklist_hits),
        "optional_score": optional_score,
        "optional_max": optional_max_score,
        "combined_score": score + optional_score,
        "combined_max": max_score + optional_max_score,
        "skipped_checks": list(skipped_checks),
        "score_breakdown": breakdown,
    }
