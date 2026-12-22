"""Focused regression tests for social evidence and hybrid-model boundaries."""

import unittest
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import app as application
from agents.social_intelligence.investigation_orchestrator import SocialInvestigationOrchestrator
from agents.social_intelligence.risk_score import SocialThreatIntelligenceEngine
from agents.social_intelligence.url_features import URL_FEATURES, extract_url_features, normalise_url
from agents.social_intelligence.url_model import URLModelService
from agents.social_intelligence.url_rules import url_rule_evidence
from social_defense import _connection, initialize_database, send_high_risk_alert


class _AvailableModel:
    def status(self):
        return {"available": True, "mode": "validated_hybrid", "model_version": "test-bundle"}

    def predict(self, url, rule_risk=0):
        return {
            "available": True, "url": url, "random_forest_probability": 0.82,
            "xgboost_probability": 0.88, "hybrid_probability": 0.85,
            "threshold": 0.5, "prediction": "phishing", "model_version": "test-bundle",
        }


class SocialIntelligenceTests(unittest.TestCase):
    def test_url_feature_contract_rejects_non_http_input(self):
        self.assertEqual(normalise_url("example.com"), "")
        with self.assertRaises(ValueError):
            extract_url_features("mailto:help@example.com")

    def test_url_feature_contract_is_complete(self):
        features = extract_url_features("https://login-support.example.com/path?a=1&b=2")
        self.assertEqual(tuple(features), URL_FEATURES)
        self.assertEqual(features["https_flag"], 1)
        self.assertEqual(features["query_param_count"], 2)
        self.assertEqual(features["has_hyphen_in_domain"], 1)

    def test_fraudulent_job_offer_has_dedicated_rule_evidence(self):
        result = SocialThreatIntelligenceEngine().analyse({"posts": "Instant hiring. Pay a registration fee and attend a Telegram interview."})
        categories = [module["category"] for module in result["modules"] if module["score"]]
        self.assertIn("Potential Fraudulent Job Offer", categories)
        self.assertIsNone(result["confidence_score"])

    def test_keyword_evidence_is_boundary_aware_and_context_aware(self):
        result = SocialThreatIntelligenceEngine().analyse({
            "posts": "Security awareness: do not share your password or OTP. Learn how to avoid phishing.",
        })
        phishing = next(module for module in result["modules"] if module["module"] == "Phishing / Credential Theft")
        self.assertTrue(phishing["contextual_review"])
        self.assertLess(phishing["score"], 32)
        malware = next(module for module in result["modules"] if module["module"] == "Malware-related Content")
        self.assertEqual(malware["score"], 0)

    def test_unicode_brand_like_url_is_explicit_review_evidence(self):
        score, signals = url_rule_evidence("https://раypal.example/login")
        self.assertGreater(score, 0)
        self.assertTrue(any("Unicode" in signal or "punycode" in signal for signal in signals))

    def test_missing_model_is_explicitly_unavailable(self):
        service = URLModelService(Path("not-a-real-social-model-bundle"))
        status = service.status()
        self.assertFalse(status["available"])
        self.assertEqual(status["mode"], "rules_only")

    def test_current_model_bundle_integrity_is_verified_before_loading(self):
        status = URLModelService().status()
        self.assertTrue(status["available"])
        self.assertTrue(status["integrity"]["verified"])

    def test_production_refuses_an_unsigned_model_bundle(self):
        with patch.dict(os.environ, {"CYBERDEFENSE_ENV": "production"}, clear=False):
            status = URLModelService().status()
        self.assertFalse(status["available"])
        self.assertIn("SOCIAL_MODEL_INTEGRITY_KEY", status["reason"])

    def test_orchestrator_preserves_model_and_llm_provenance(self):
        result = SocialInvestigationOrchestrator(model_service=_AvailableModel()).analyse({
            "platform": "instagram", "username_or_url": "example", "posts": "Verify your account at https://login-example.test/claim",
        })
        self.assertTrue(result["model_status"]["available"])
        self.assertEqual(result["model_predictions"][0]["prediction"], "phishing")
        self.assertEqual(result["llm_investigation"]["status"], "not_configured")
        self.assertTrue(any(item["kind"] == "model" for item in result["evidence"]))


class SocialRouteTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.original_data_dir = application.app.config["DATA_DIR"]
        application.app.config.update(TESTING=True, DATA_DIR=self.temporary.name)
        with application.app.app_context():
            initialize_database()
            with _connection() as connection:
                connection.execute(
                    "INSERT INTO social_users VALUES (?,?,?,?,?,?,?,?,?)",
                    ("social-test-user", "Social Test", "social-test@example.test", None, 1, None, None, "2026-10-10T00:00:00+00:00", "user"),
                )
        self.client = application.app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = "social-test-user"
            session["csrf_token"] = "social-test-token"

    def tearDown(self):
        application.app.config["DATA_DIR"] = self.original_data_dir
        self.temporary.cleanup()

    def _analyse(self, platform):
        return self.client.post(
            "/api/social/threat-intelligence",
            json={
                "platform": platform, "username_or_url": "same-handle", "username": "same-handle",
                "posts": "Verify your account at https://login-support.example.com/verify?account=1",
                "url": "https://login-support.example.com/verify?account=1", "followers": 2, "following": 90,
                "account_age_days": 2, "default_profile_picture": True,
            },
            headers={"X-CSRF-Token": "social-test-token"},
        )

    def test_social_route_persists_evidence_and_authorised_cross_platform_candidate(self):
        first = self._analyse("instagram")
        self.assertEqual(first.status_code, 200)
        first_payload = first.get_json()
        self.assertTrue(first_payload["result"]["model_status"]["available"])
        self.assertTrue(first_payload["result"]["evidence"])
        self.assertIn("Random Forest/XGBoost", first_payload["result"]["assessment_method"])
        self.assertTrue(first_payload["analysis_id"].startswith("SM-"))
        second = self._analyse("linkedin")
        self.assertEqual(second.status_code, 200)
        second_payload = second.get_json()
        self.assertEqual(second_payload["result"]["correlations"][0]["confidence"], "candidate")
        report = self.client.get(second_payload["report_json_url"])
        self.assertEqual(report.status_code, 200)
        self.assertIn(b'"evidence"', report.data)

    @patch("social_defense._send_mail")
    def test_only_a_high_risk_assessment_sends_an_owner_alert(self, send_mail):
        with application.app.app_context():
            low_status = send_high_risk_alert(
                "social-test-user", analysis_type="social-media", analysis_id="SM-LOW",
                severity="Medium", risk_score=70, details="Test assessment.",
            )
            high_status = send_high_risk_alert(
                "social-test-user", analysis_type="social-media", analysis_id="SM-HIGH",
                severity="High", risk_score=71, details="Test assessment.",
            )
        self.assertEqual(low_status, "Not required")
        self.assertEqual(high_status, "Email sent")
        send_mail.assert_called_once()
        recipient, subject, body = send_mail.call_args.args[:3]
        self.assertEqual(recipient, "social-test@example.test")
        self.assertIn("High-risk", subject)
        self.assertIn("SM-HIGH", body)

    def test_owner_can_submit_and_read_one_review_outcome(self):
        assessment = self._analyse("instagram").get_json()
        route = f"/api/social/analyses/{assessment['analysis_id']}/review"
        written = self.client.put(route, json={"disposition": "false_positive", "notes": "Authorised awareness post."}, headers={"X-CSRF-Token": "social-test-token"})
        self.assertEqual(written.status_code, 201)
        self.assertEqual(written.get_json()["review"]["disposition"], "false_positive")
        fetched = self.client.get(route)
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.get_json()["review"]["notes"], "Authorised awareness post.")

    def test_admin_model_health_exposes_aggregate_not_raw_submissions(self):
        self._analyse("instagram")
        with application.app.app_context():
            with _connection() as connection:
                connection.execute("UPDATE social_users SET role='admin' WHERE id=?", ("social-test-user",))
        health = self.client.get("/api/admin/social/model-health?days=7")
        self.assertEqual(health.status_code, 200)
        payload = health.get_json()
        self.assertEqual(payload["drift_status"], "available")
        self.assertGreaterEqual(payload["model_observations"], 1)
        self.assertTrue(payload["model_integrity"]["verified"])


if __name__ == "__main__":
    unittest.main()
