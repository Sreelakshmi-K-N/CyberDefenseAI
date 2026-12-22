import re
from ._helpers import text_of


class SpamDetector:
    def analyse(self, data):
        text = text_of(data)
        urls = re.findall(r"https?://\S+", text)
        repeated = bool(re.search(r"(.)\1{6,}", text))
        signals, score = [], 0
        if len(urls) >= 3: score += 30; signals.append("multiple links in one submission")
        if repeated: score += 20; signals.append("repetitive character pattern")
        if text.count("!!!") >= 2: score += 15; signals.append("excessive promotional punctuation")
        return {"module": "Spam", "score": min(score, 100), "signals": signals, "category": "Spam"}
