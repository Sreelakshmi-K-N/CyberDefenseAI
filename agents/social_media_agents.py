"""Legacy demonstration agents kept for backwards-compatible experiments.

They are intentionally *not* connected to the production route.  The live
social-analysis workflow is ``agents.social_intelligence``: it provides
evidence IDs, validated URL-model provenance, consent-bound enrichment,
agent-level decision provenance, and user-scoped persistence.  Do not compose
this legacy pipeline with the live one, because its overlapping keyword and
URL scores would double-count evidence.
"""

import re
from urllib.parse import urlparse


class SocialDetectionAgent:
    """Detect suspicious patterns in public/demo social-media content."""

    suspicious_terms = (
        "verify now", "account will be blocked", "click now", "claim now",
        "limited time", "winner", "won", "giveaway", "urgent", "otp",
        "password", "crypto investment", "double your money", "act now",
    )

    def analyse(self, public_data):
        content = public_data.get("content", "")
        normalized = content.lower()
        urls = re.findall(r"https?://[^\s<>'\"]+", content, flags=re.IGNORECASE)
        hits = [term for term in self.suspicious_terms if term in normalized]
        url, url_score, url_reasons = self._best_url(urls)
        content_score = min(len(hits) * 18 + (15 if hits and urls else 0), 75)
        fake_score, fake_reasons = self._fake_profile_score(public_data.get("profile", {}))
        score = max(url_score, content_score, fake_score)

        if url_score >= max(content_score, fake_score) and score:
            threat_type, reasons = "Potential phishing URL", url_reasons or ["suspicious URL pattern"]
        elif fake_score >= content_score and fake_score:
            threat_type, reasons = "Possible fake-account indicator", fake_reasons
        elif content_score:
            threat_type, reasons = "Potential scam or spam content", ["suspicious phrases: " + ", ".join(hits)]
        else:
            threat_type, reasons = "No suspicious pattern detected", []

        return {
            "threat_detected": bool(score),
            "threat_type": threat_type,
            "base_risk_score": score,
            "confidence": min(99, max(0, score + 8)) if score else 0,
            "detected_url": url,
            "reasons": reasons,
            "keyword_hits": hits,
        }

    def _best_url(self, urls):
        best_url, best_score, best_reasons = None, 0, []
        for url in urls:
            host = urlparse(url).netloc.lower().split(":")[0]
            score, reasons = 0, []
            if "@" in url or "xn--" in host:
                score += 45
                reasons.append("obfuscated URL structure")
            if any(host == shortener or host.endswith("." + shortener) for shortener in ("bit.ly", "tinyurl.com", "t.co", "goo.gl")):
                score += 25
                reasons.append("URL shortener requires destination verification")
            if any(term in host for term in ("login", "verify", "secure", "account", "support")):
                score += 25
                reasons.append("credential-themed domain wording")
            if any(brand in host for brand in ("instagram", "facebook", "twitter", "paypal", "google", "microsoft")) and host not in {
                "x.com", "twitter.com", "instagram.com", "facebook.com", "paypal.com", "google.com", "microsoft.com"
            }:
                score += 35
                reasons.append("brand-like domain should be verified")
            if score > best_score:
                best_url, best_score, best_reasons = url, min(score, 100), reasons
        return best_url, best_score, best_reasons

    def _fake_profile_score(self, profile):
        followers = int(profile.get("followers", 0) or 0)
        following = int(profile.get("following", 0) or 0)
        age_days = int(profile.get("account_age_days", 365) or 365)
        reasons, score = [], 0
        if followers and following / max(followers, 1) >= 15:
            score += 30
            reasons.append("unusual following-to-follower ratio")
        if age_days < 14:
            score += 25
            reasons.append("very new account profile")
        return min(score, 100), reasons


class SocialAnalysisAgent:
    """Enrich detection with an MCP-compatible intelligence adapter."""

    def __init__(self, intelligence_tool):
        self.intelligence_tool = intelligence_tool

    def analyse(self, detection):
        intelligence = self.intelligence_tool.lookup_url(detection.get("detected_url"))
        risk = min(100, max(detection.get("base_risk_score", 0), intelligence["risk_contribution"]))
        reasons = detection.get("reasons", []) + intelligence.get("indicators", [])
        impact = "Potential credential theft or account compromise" if risk >= 71 else "Potential user deception or unwanted engagement" if risk >= 31 else "Continue monitoring public content"
        return {
            **detection,
            "risk_score": risk,
            "severity": "HIGH" if risk >= 71 else "MEDIUM" if risk >= 31 else "LOW",
            "possible_impact": impact,
            "reason": "; ".join(dict.fromkeys(reasons)) or "No suspicious pattern detected",
            "intelligence": intelligence,
        }


class SocialDecisionAgent:
    """Apply the explicit risk thresholds defined for the project."""

    def decide(self, analysis):
        score = analysis["risk_score"]
        if score >= 71:
            return {"decision": "HIGH-RISK ALERT", "actions": ["generate alert", "generate threat report", "recommend blocking"], "recommended_action": "Do not open or share the link. Verify through the official website or app; block only after explicit authorization."}
        if score >= 31:
            return {"decision": "WARNING", "actions": ["warning", "generate threat report", "monitor"], "recommended_action": "Treat the content as suspicious and independently verify the sender or offer."}
        return {"decision": "SAFE / MONITOR", "actions": ["monitor"], "recommended_action": "No immediate action is required; continue monitoring public content."}


class SocialResponseAgent:
    """Build a safe response payload for storage, alerts, and reports."""

    def respond(self, analysis, decision):
        return {
            **analysis,
            **decision,
            "alert_generated": analysis["risk_score"] >= 31,
            "report_generated": analysis["threat_detected"],
        }
