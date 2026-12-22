from ._helpers import keyword_result, text_of


class CyberThreatDetector:
    def analyse(self, data):
        return keyword_result(text_of(data), ("ddos", "ransomware", "malware", "exploit", "zero day", "data breach", "credential dump", "stealer", "botnet", "keylogger", "remote access trojan", "डेटा उल्लंघन"), 14, "Cyber Threat")
