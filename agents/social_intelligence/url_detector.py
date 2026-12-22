"""Offline URL heuristics. A future reputation service can implement this API."""

import re

from .url_rules import url_rule_evidence


class URLDetector:
    def analyse(self, data):
        text = " ".join((str(data.get("posts", "")), str(data.get("url", ""))))
        urls = re.findall(r"https?://[^\s<>'\"]+", text, re.I)
        signals, score = [], 0
        for url in urls:
            url_score, url_signals = url_rule_evidence(url)
            score += url_score
            signals.extend(url_signals)
        return {"module": "Suspicious URL", "score": min(score, 100), "signals": list(dict.fromkeys(signals)), "category": "Suspicious URL"}
