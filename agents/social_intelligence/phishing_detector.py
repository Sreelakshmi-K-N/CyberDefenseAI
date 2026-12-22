from ._helpers import keyword_result, text_of


class PhishingDetector:
    def analyse(self, data):
        return keyword_result(text_of(data), (
            "verify your account", "password", "otp", "login now", "account suspended",
            "click the link", "security alert", "confirm your identity", "sign in immediately",
            "पासवर्ड", "ओटीपी", "खाता सत्यापित", "लॉगिन करें",
        ), 16, "Phishing / Credential Theft")
