"""Stable, explainable URL features used by the social phishing classifiers.

The training dataset included with the project uses the feature names below.
Keeping extraction here makes the inference contract reviewable and prevents a
model from silently receiving a different column order at runtime.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, urlparse


URL_FEATURES = (
    "url_length",
    "has_ip_address",
    "dot_count",
    "https_flag",
    "url_entropy",
    "token_count",
    "subdomain_count",
    "query_param_count",
    "tld_length",
    "path_length",
    "has_hyphen_in_domain",
    "number_of_digits",
    "tld_popularity",
    "suspicious_file_extension",
    "domain_name_length",
    "percentage_numeric_chars",
)

FEATURE_CONTRACT_VERSION = "social-url-lexical-v1"
_POPULAR_TLDS = {"com", "org", "net", "edu", "gov", "co", "io", "ai", "in", "uk", "de", "jp", "au", "ca"}
_SUSPICIOUS_EXTENSIONS = {"exe", "msi", "scr", "bat", "cmd", "js", "vbs", "ps1", "jar", "apk", "zip", "rar"}


def normalise_url(value: Any) -> str:
    """Return a bounded HTTP(S) URL or an empty value.

    This normalises only for feature extraction. It does not fetch, expand, or
    otherwise contact the URL.
    """
    url = str(value or "").strip()
    if not url or len(url) > 2048:
        return ""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return ""
    return url


def extract_urls(value: Any) -> list[str]:
    """Extract unique HTTP(S) URLs without resolving shorteners or visiting them."""
    text = str(value or "")
    candidates = re.findall(r"https?://[^\s<>'\"]+", text, flags=re.IGNORECASE)
    urls: list[str] = []
    for candidate in candidates:
        url = normalise_url(candidate.rstrip(".,;:!?)]}"))
        if url and url not in urls:
            urls.append(url)
    return urls


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in Counter(value).values())


def _host_is_ip(host: str) -> int:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return 1
    except ValueError:
        return 0


def extract_url_features(value: Any) -> dict[str, float | int]:
    """Create the v1 lexical feature vector for a single URL.

    Callers must reject an empty normalised URL instead of treating its all-zero
    vector as a legitimate classification input.
    """
    url = normalise_url(value)
    if not url:
        raise ValueError("A complete HTTP(S) URL is required for URL classification.")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    labels = [label for label in host.split(".") if label]
    tld = labels[-1] if labels else ""
    registrable = labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")
    path_leaf = parsed.path.rsplit("/", 1)[-1].lower()
    extension = path_leaf.rsplit(".", 1)[-1] if "." in path_leaf else ""
    digit_count = sum(character.isdigit() for character in url)
    return {
        "url_length": len(url),
        "has_ip_address": _host_is_ip(host),
        "dot_count": url.count("."),
        "https_flag": int(parsed.scheme.lower() == "https"),
        "url_entropy": round(_entropy(url), 9),
        "token_count": len(re.findall(r"[A-Za-z0-9]+", url)),
        "subdomain_count": max(0, len(labels) - 2),
        "query_param_count": len(parse_qsl(parsed.query, keep_blank_values=True)),
        "tld_length": len(tld),
        "path_length": len(parsed.path or ""),
        "has_hyphen_in_domain": int("-" in host),
        "number_of_digits": digit_count,
        "tld_popularity": int(tld in _POPULAR_TLDS),
        "suspicious_file_extension": int(extension in _SUSPICIOUS_EXTENSIONS),
        "domain_name_length": len(registrable),
        "percentage_numeric_chars": round((digit_count / len(url)) * 100, 9) if url else 0,
    }
