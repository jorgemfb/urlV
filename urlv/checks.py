"""Shared check-result normalization helpers."""

from __future__ import annotations

import os
import re
from copy import deepcopy
from typing import Any, Iterable

REDACTED = "[REDACTED]"
SECRET_ENV_VARS = (
    "GOOGLE_SAFE_BROWSING_API_KEY",
    "URLHAUS_AUTH_KEY",
    "VIRUSTOTAL_API_KEY",
    "URLSCAN_API_KEY",
    "SHODAN_API_KEY",
    "CENSYS_API_TOKEN",
    "NETLAS_API_KEY",
    "ABUSEIPDB_API_KEY",
    "IP_API_KEY",
)
ERROR_TEXT_KEYS = {"error", "reason", "warning", "error_message", "trace"}
_URL_SECRET_RE = re.compile(
    r"(?i)([?&](?:key|api[_-]?key|token|access_token|auth[_-]?key)=)[^&\s\"'<>]+"
)


def _known_secrets(extra: Iterable[str | None] = ()) -> list[str]:
    candidates = [os.getenv(name) for name in SECRET_ENV_VARS] + list(extra)
    return [secret for secret in candidates if secret and len(secret) >= 8]


def redact_secrets(text: Any, extra: Iterable[str | None] = ()) -> str:
    """Redact API keys from free text such as exception messages.

    Some client libraries (e.g. googleapiclient) embed the request URL, API key
    included, in the exception text.
    """
    cleaned = _URL_SECRET_RE.sub(rf"\1{REDACTED}", str(text))
    for secret in _known_secrets(extra):
        cleaned = cleaned.replace(secret, REDACTED)
    return cleaned


def redact_value(value: Any, extra: Iterable[str | None] = (), _key: str | None = None) -> Any:
    """Recursively redact secrets in a result structure.

    Known key values are removed everywhere; URL query secrets are only
    rewritten inside error-like fields so analyzed URLs stay intact.
    """
    if isinstance(value, dict):
        return {k: redact_value(v, extra, k if isinstance(k, str) else None) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(item, extra, _key) for item in value]
    if isinstance(value, str):
        if _key in ERROR_TEXT_KEYS:
            return redact_secrets(value, extra)
        for secret in _known_secrets(extra):
            value = value.replace(secret, REDACTED)
    return value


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
