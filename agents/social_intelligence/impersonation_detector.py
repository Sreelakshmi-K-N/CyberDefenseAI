"""Detect generic impersonation claims without asserting a real identity match."""

from ._helpers import text_of


class ImpersonationDetector:
    def analyse(self, data):
        text = text_of(data)
        signals = [term for term in (
            "official support", "customer support", "verified account",
            "backup account", "new official account", "account recovery dm",
            "contact our support", "replacement account",
        ) if term in text]
        return {"module": "Impersonation", "score": min(100, len(signals) * 20), "signals": signals, "category": "Possible Impersonation"}
