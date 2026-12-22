"""Rule evidence for employment scams; identity verification remains human-led."""

from ._helpers import keyword_result, text_of


class FraudulentJobDetector:
    def analyse(self, data):
        return keyword_result(
            text_of(data),
            (
                "pay a registration fee", "pay training fee", "pay processing fee",
                "job offer without interview", "instant hiring", "work from home income",
                "telegram interview", "whatsapp interview", "send your id for job",
                "recruiter fee", "equipment reimbursement check", "नौकरी के लिए शुल्क",
                "बिना इंटरव्यू नौकरी", "टेलीग्राम इंटरव्यू",
            ),
            15,
            "Potential Fraudulent Job Offer",
        )
