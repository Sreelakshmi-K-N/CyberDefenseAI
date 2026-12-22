"""A safe, local-first threat-intelligence tool adapter.

The interface mirrors the small request/response boundary used by MCP tools.
It deliberately returns a DEMO/MOCK source when no external provider has been
configured, rather than implying that a third-party service was contacted.
"""

import base64
import json
import os
from urllib.parse import urlparse
from urllib.request import Request, urlopen


class LocalMockThreatIntelligenceTool:
    """Offline URL reputation tool suitable for demonstrations and testing."""

    name = "local_mock_url_reputation"
    mode = "DEMO/MOCK"
    description = "Local rule-based reputation check; no external API call is made."

    def lookup_url(self, url):
        if not url:
            return self._result(False, [], 0)

        host = urlparse(url).netloc.lower().split(":")[0]
        indicators = []
        risk_score = 0

        if "xn--" in host or "@" in url:
            indicators.append("obfuscated or punycode URL structure")
            risk_score += 45
        if any(word in host for word in ("login", "verify", "secure", "account", "support")):
            indicators.append("credential-themed domain wording")
            risk_score += 25
        if any(brand in host for brand in ("instagram", "facebook", "paypal", "google", "microsoft")) and host not in {
            "instagram.com", "facebook.com", "paypal.com", "google.com", "microsoft.com"
        }:
            indicators.append("brand-like domain requires verification")
            risk_score += 35
        if any(host == shortener or host.endswith("." + shortener) for shortener in ("bit.ly", "tinyurl.com", "t.co", "goo.gl")):
            indicators.append("shortened URL destination is not visible")
            risk_score += 25

        return self._result(bool(indicators), indicators, min(risk_score, 100))

    def _result(self, suspicious, indicators, score):
        return {
            "tool": self.name,
            "mode": self.mode,
            "external_service_contacted": False,
            "independent_evidence": False,
            "suspicious": suspicious,
            "risk_contribution": score,
            "indicators": indicators,
            "message": "Local DEMO/MOCK intelligence result. Configure an approved external adapter for live reputation data.",
        }


class ThreatIntelligenceAdapter(LocalMockThreatIntelligenceTool):
    """MCP-style adapter which uses VirusTotal only when its key is configured."""

    name = "virustotal_url_reputation"

    def lookup_url(self, url):
        key = os.environ.get("VIRUSTOTAL_API_KEY")
        if not key or not url:
            result = super().lookup_url(url)
            result.update({"mode": "INTERNAL HEURISTICS", "tools_used": ["internal_url_heuristics"] if url else [], "message": "VirusTotal is unavailable because VIRUSTOTAL_API_KEY is not configured."})
            return result
        try:
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            request = Request(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers={"x-apikey": key})
            with urlopen(request, timeout=12) as response:
                stats = json.load(response)["data"]["attributes"]["last_analysis_stats"]
            malicious, suspicious = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
            score = min(100, malicious * 20 + suspicious * 10)
            return {"tool": self.name, "mode": "LIVE", "external_service_contacted": True, "independent_evidence": True, "tools_used": [self.name], "suspicious": bool(score), "risk_contribution": score, "indicators": [f"VirusTotal detections: {malicious} malicious, {suspicious} suspicious"], "message": "Live VirusTotal URL reputation lookup completed."}
        except Exception as error:
            result = super().lookup_url(url)
            result.update({"mode": "INTERNAL HEURISTICS", "tools_used": ["internal_url_heuristics"], "message": f"VirusTotal lookup unavailable ({type(error).__name__}); internal analysis was used."})
            return result
