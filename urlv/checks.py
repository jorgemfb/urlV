"""Shared check-result normalization helpers."""

from __future__ import annotations

from copy import deepcopy
from typing import Any


def normalize_check_result(name: str, value: Any) -> Any:
    """Add a uniform status envelope to dict-like check results."""
    if name == "trust_score" or not isinstance(value, dict):
        return value

    result = deepcopy(value)
    result.setdefault("check", name)
    result.setdefault("status", _infer_status(name, result))
    return result


def _infer_status(name: str, result: dict[str, Any]) -> str:
    if result.get("skipped"):
        return "skipped"
    if result.get("error"):
        return "error"
    if name in {"blacklists", "virustotal", "safe_browsing"} and _has_detection(result):
        return "detected"
    if result.get("listed") is True or result.get("threats_detected") is True:
        return "detected"
    if result.get("found") is False:
        return "not_found"
    return "ok"


def _has_detection(result: dict[str, Any]) -> bool:
    for value in result.values():
        if isinstance(value, dict) and (
            value.get("listed") is True or value.get("threats_detected") is True
        ):
            return True
    return False
