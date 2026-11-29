"""Security guardrails: IOC defanging and untrusted alert-field sanitization."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict
from typing import Any

URL_PATTERN = re.compile(r"\b(https?)://((?:[^\s/@]+@)?[A-Za-z0-9.-]+)(/[^\s\"'<>]*)?", re.IGNORECASE)
IPV4_PATTERN = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"),
    re.compile(r"(?i)system\s*prompt\s*:"),
    re.compile(r"(?i)you\s+are\s+now\s+in\s+developer\s+mode"),
    re.compile(r"(?i)execute\s+tool\s+call"),
]


RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def defang_ip(ip_str: str) -> str:
    """Defang external IPv4 addresses while preserving RFC1918 internal addresses."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        # Leading-zero octets (198.051.100.074) fail parsing, so defang anything IPv4-shaped.
        if IPV4_PATTERN.fullmatch(ip_str.strip()):
            return ip_str.strip().replace(".", "[.]")
        return ip_str

    if ip_obj.is_loopback or ip_obj.is_link_local:
        return str(ip_obj)
    if isinstance(ip_obj, ipaddress.IPv4Address) and any(ip_obj in net for net in RFC1918_NETWORKS):
        return str(ip_obj)
    return str(ip_obj).replace(".", "[.]")


def defang_url(url: str) -> str:
    """Defang http/https scheme and domain separators for safe analyst display."""
    def _replace(match: re.Match[str]) -> str:
        scheme = match.group(1).lower().replace("http", "hxxp")
        host = match.group(2).replace(".", "[.]")
        path = match.group(3) or ""
        return f"{scheme}://{host}{path}"

    return URL_PATTERN.sub(_replace, url)


def defang_text(text: str) -> str:
    """Defang public URLs and public IPv4 indicators inside free-form triage summaries."""
    without_urls = defang_url(text)

    def _replace_ip(match: re.Match[str]) -> str:
        return defang_ip(match.group(1))

    return IPV4_PATTERN.sub(_replace_ip, without_urls)


def clean_alert(alert: Any) -> tuple[dict[str, Any], bool]:
    """Return a copy of an alert dataclass with every text field sanitized, plus an injection flag."""
    data = asdict(alert)
    flagged = False
    for key, value in data.items():
        items = value if isinstance(value, list) else [value]
        cleaned = []
        for item in items:
            if isinstance(item, str):
                item, hit = sanitize_untrusted_text(item)
                flagged = flagged or hit
            cleaned.append(item)
        data[key] = cleaned if isinstance(value, list) else cleaned[0]
    return data, flagged


def sanitize_untrusted_text(text: str) -> tuple[str, bool]:
    """Flag and neutralize suspected prompt-injection directives in raw alert fields."""
    flagged = False
    cleaned = text
    for pattern in INJECTION_PATTERNS:
        if pattern.search(cleaned):
            flagged = True
            cleaned = pattern.sub("[REDACTED_UNTRUSTED_DIRECTIVE]", cleaned)
    return cleaned, flagged
