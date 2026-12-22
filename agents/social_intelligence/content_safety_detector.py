from ._helpers import keyword_result, text_of


class ContentSafetyDetector:
    def analyse(self, data):
        # Contextual review is still required; this is only a moderation signal.
        return keyword_result(text_of(data), ("kill yourself", "racial slur", "i will kill", "hate you", "go die", "मार दूंगा"), 18, "Toxic / Hate Content")
