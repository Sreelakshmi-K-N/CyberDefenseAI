from ._helpers import keyword_result, text_of


class ScamDetector:
    def analyse(self, data):
        return keyword_result(text_of(data), (
            "double your money", "guaranteed return", "crypto investment", "send money", "gift card",
            "wire transfer", "prize winner", "limited offer", "investment opportunity", "advance fee",
            "पैसे भेजें", "गारंटीड रिटर्न", "इनाम विजेता",
        ), 14, "Scam / Financial Fraud")
