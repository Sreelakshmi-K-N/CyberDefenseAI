"""Safe, explainable text matching shared by social-evidence agents.

These helpers deliberately do not attempt to infer author intent.  They make
the deterministic rules more robust to punctuation, case, common leetspeak,
and a small number of invisible Unicode characters while preserving the exact
rule hit as evidence for a human reviewer.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Iterable


_INVISIBLE = re.compile(r"[\u00ad\u034f\u061c\u200b-\u200f\u2060\ufeff]")
_LEETSPEAK = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})
_PROTECTIVE_CONTEXT = (
    "how to avoid", "how to spot", "how to report", "awareness", "security training",
    "educational", "education", "news report", "news article", "research", "example of",
    "do not click", "don't click", "do not share", "don't share", "stay safe", "protect yourself",
)


def normalise_text(value: Any) -> str:
    """Normalise display text for matching without modifying stored evidence."""
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", str(value or "")).casefold())


def text_of(data: dict[str, Any]) -> str:
    return " ".join(normalise_text(data.get(key, "")) for key in ("bio", "posts", "username_or_url"))


def _term_pattern(term: str) -> re.Pattern[str]:
    # A boundary-aware, punctuation-tolerant pattern catches e.g.
    # "verify-your-account" while keeping "rat" from matching "celebrate".
    parts = [re.escape(part) for part in normalise_text(term).split()]
    return re.compile(r"(?<!\w)" + r"[\s\W_]+".join(parts) + r"(?!\w)", re.IGNORECASE)


def _matched_terms(text: str, keywords: Iterable[str]) -> list[str]:
    leet_normalised = text.translate(_LEETSPEAK)
    hits: list[str] = []
    for term in keywords:
        pattern = _term_pattern(term)
        if pattern.search(text) or pattern.search(leet_normalised):
            hits.append(term)
    return hits


def _protective_context(text: str) -> bool:
    """Flag, rather than hide, a likely educational or preventative context."""
    return any(marker in text for marker in _PROTECTIVE_CONTEXT)


def keyword_result(text: str, keywords: Iterable[str], weight: int, category: str) -> dict[str, Any]:
    hits = _matched_terms(text, keywords)
    contextual_review = bool(hits and _protective_context(text))
    score = min(100, len(hits) * weight)
    signals: list[str] = hits.copy()
    if contextual_review:
        # A safety-awareness post should still be reviewable, but keyword-only
        # evidence must not receive the same priority as a direct lure.
        score = max(1, round(score * 0.35))
        signals.append("protective or educational context detected; confirm intent during review")
    return {
        "module": category,
        "score": score,
        "signals": signals,
        "category": category,
        "contextual_review": contextual_review,
    }
