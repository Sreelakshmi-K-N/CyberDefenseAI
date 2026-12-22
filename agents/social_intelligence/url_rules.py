"""Explainable URL heuristics shared by rule-only and hybrid evaluation paths."""

from __future__ import annotations

import re
import unicodedata
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import urlparse

from .url_features import normalise_url


_KNOWN_BRANDS = {
    "instagram": {"instagram.com"}, "facebook": {"facebook.com"}, "google": {"google.com"},
    "microsoft": {"microsoft.com"}, "paypal": {"paypal.com"}, "linkedin": {"linkedin.com"},
    "telegram": {"telegram.org", "telegram.me"}, "whatsapp": {"whatsapp.com"}, "x": {"x.com", "twitter.com"},
}


def _ascii_host(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return host.lower()


def _script_groups(value: str) -> set[str]:
    groups: set[str] = set()
    for character in value:
        if not character.isalpha():
            continue
        name = unicodedata.name(character, "")
        for group in ("LATIN", "CYRILLIC", "GREEK", "DEVANAGARI", "ARABIC"):
            if group in name:
                groups.add(group)
                break
    return groups


def _brand_like_host(host: str) -> bool:
    labels = [re.sub(r"[^a-z0-9]", "", label.lower()) for label in host.split(".") if label]
    registrable = ".".join(host.split(".")[-2:]) if "." in host else host
    for brand, official_domains in _KNOWN_BRANDS.items():
        if registrable in official_domains or host in official_domains:
            continue
        for label in labels:
            if len(label) < 4:
                continue
            # Do not assert impersonation: this merely identifies a domain
            # whose spelling closely resembles a high-value public brand.
            if brand in label or SequenceMatcher(None, label, brand).ratio() >= 0.84:
                return True
    return False


def url_rule_evidence(value: Any) -> tuple[int, list[str]]:
    """Return a bounded, deterministic URL risk signal without network access."""
    url = normalise_url(value)
    if not url:
        return 0, []
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    ascii_host = _ascii_host(host)
    score, signals = 0, []
    if parsed.scheme.lower() == "http":
        score += 10
        signals.append("unencrypted HTTP link")
    if "xn--" in ascii_host or "@" in url:
        score += 45
        signals.append("obfuscated or punycode URL")
    if any(ord(character) > 127 for character in host) and len(_script_groups(host)) > 1:
        score += 30
        signals.append("mixed-script Unicode hostname requires independent verification")
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        score += 30
        signals.append("raw IP-address URL")
    if any(word in ascii_host for word in ("verify", "secure", "login", "wallet", "support")):
        score += 15
        signals.append("credential-themed domain wording")
    if _brand_like_host(ascii_host):
        score += 25
        signals.append("brand-like hostname requires independent verification")
    if ascii_host in {"bit.ly", "tinyurl.com", "t.co", "cutt.ly"}:
        score += 20
        signals.append("shortened URL requires verification")
    return min(score, 100), signals
