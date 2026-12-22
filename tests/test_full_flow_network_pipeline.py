"""Regression tests for the selected raw full-flow detector and dashboard data."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pandas as pd

import app as application
from agents.threat_detection_agent import ThreatDetectionAgent
from models.full_flow_pipeline import RAW_FLOW_FEATURES
from network_store import NetworkStore
from social_defense import initialize_database


ROOT = Path(__file__).resolve().parents[1]
HELD_OUT_FILE = ROOT / "dataset" / "UNSW_NB15_testing-set.csv"


def saved_result(prediction, is_attack, confidence, risk_score, severity):
    return {
        "detection": {
            "prediction": prediction,
            "is_attack": is_attack,
            "confidence": confidence,
        },
        "risk_assessment": {"risk_score": risk_score, "severity": severity},
        "classification": {"attack_type": "Not available for manual input"},
    }


class FullFlowDetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.agent = ThreatDetectionAgent()
        cls.held_out = pd.read_csv(HELD_OUT_FILE)

    @staticmethod
    def raw_flow(row):
        return {
            name: row[name].item() if hasattr(row[name], "item") else row[name]
            for name in RAW_FLOW_FEATURES
        }

    def test_held_out_normal_and_attack_records_reach_the_selected_model(self):
        for label in (0, 1):
            row = self.held_out.loc[self.held_out["label"] == label].iloc[0]
            flow = self.raw_flow(row)
            pipeline = self.agent.full_flow_pipeline
            direct_probabilities = dict(zip(pipeline.classes_.tolist(), pipeline.predict_proba(pd.DataFrame([flow]))[0]))
            threshold = self.agent.full_flow_metadata["decision_policy"]["attack_probability_threshold"]
            direct_prediction = int(direct_probabilities[1] >= threshold)

            result = self.agent.detect_threat(flow)

            self.assertEqual(result["is_attack"], direct_prediction == 1)
            self.assertEqual(result["prediction"], "Attack" if direct_prediction else "Normal")
            self.assertEqual(result["probabilities"], {
                str(key): round(float(value) * 100, 2)
                for key, value in direct_probabilities.items()
            })
            self.assertEqual(result["input_schema"], "raw-unsw-full-flow")
            self.assertEqual(result["attack_probability_threshold"], threshold)
            self.assertEqual(result["attack_probability"], round(float(direct_probabilities[1]) * 100, 2))

    def test_held_out_tcp_udp_and_ospf_records_keep_the_full_feature_contract(self):
        # The supplied official test split has no ICMP rows; OSPF is present
        # and still exercises a third categorical traffic pattern.  ICMP input
        # is covered by the manual model's explicit one-hot contract test.
        for protocol in ("tcp", "udp", "ospf"):
            row = self.held_out.loc[self.held_out["proto"] == protocol].iloc[0]
            result = self.agent.detect_threat(self.raw_flow(row))
            self.assertIn(result["prediction"], {"Normal", "Attack"})
            self.assertEqual(set(result["probabilities"]), {"0", "1"})

    def test_unknown_categorical_value_keeps_saved_feature_order(self):
        flow = self.raw_flow(self.held_out.iloc[0])
        flow["proto"] = "future-protocol"
        result = self.agent.detect_threat(flow)
        self.assertEqual(result["input_schema"], "raw-unsw-full-flow")
        self.assertEqual(result["model_classes"], [0, 1])

    def test_missing_full_flow_artifact_degrades_without_breaking_manual_or_legacy_models(self):
        with TemporaryDirectory() as temporary:
            missing_model = Path(temporary) / "missing.joblib"
            with patch("agents.threat_detection_agent.FULL_FLOW_MODEL_PATH", missing_model):
                degraded = ThreatDetectionAgent()
        self.assertFalse(degraded.full_flow_available)
        self.assertIn("No such file", degraded.full_flow_status()["reason"])


class FullFlowApiAndDashboardTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.original_data_dir = application.app.config["DATA_DIR"]
        self.original_store = application.network_store
        application.app.config.update(TESTING=True, DATA_DIR=self.temporary.name)
        application.network_store = NetworkStore(self.temporary.name)
        with application.app.app_context():
            initialize_database()
        self.client = application.app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = "network-owner"
            session["csrf_token"] = "network-full-flow-csrf"

    def tearDown(self):
        application.network_store = self.original_store
        application.app.config["DATA_DIR"] = self.original_data_dir
        self.temporary.cleanup()

    def test_raw_full_flow_api_persists_the_actual_detector_result(self):
        row = pd.read_csv(HELD_OUT_FILE, nrows=1).iloc[0]
        features = {
            name: row[name].item() if hasattr(row[name], "item") else row[name]
            for name in RAW_FLOW_FEATURES
        }
        response = self.client.post(
            "/api/network/full-flow-analysis",
            json={"features": features},
            headers={"X-CSRF-Token": "network-full-flow-csrf"},
        )

        self.assertEqual(response.status_code, 200)
        result = response.get_json()["result"]
        self.assertEqual(result["detection"]["input_schema"], "raw-unsw-full-flow")
        self.assertEqual(result["detection"]["model_name"], "xgboost")
        stored = self.client.get("/api/history").get_json()
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["source"], "validated-full-flow")
        self.assertEqual(stored[0]["prediction"], result["detection"]["prediction"])

    def test_invalid_full_flow_is_not_persisted(self):
        response = self.client.post(
            "/api/network/full-flow-analysis",
            json={"features": {"dur": 0.1}},
            headers={"X-CSRF-Token": "network-full-flow-csrf"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get("/api/statistics").get_json()["total_analyses"], 0)

    def test_statistics_are_database_backed_and_owner_scoped(self):
        application.network_store.save(
            "network-owner", "manual", {}, saved_result("Normal", False, 80, 0, "LOW"),
        )
        application.network_store.save(
            "network-owner", "validated-full-flow", {}, saved_result("Attack", True, 90, 77, "HIGH"),
        )
        application.network_store.save(
            "another-owner", "manual", {}, saved_result("Attack", True, 95, 95, "CRITICAL"),
        )

        stats = self.client.get("/api/statistics").get_json()
        history = self.client.get("/api/history").get_json()
        self.assertEqual(stats["total_analyses"], 2)
        self.assertEqual(stats["attacks_detected"], 1)
        self.assertEqual(stats["normal_traffic"], 1)
        self.assertEqual(stats["average_risk_score"], 38.5)
        self.assertEqual({item["source"] for item in history}, {"manual", "validated-full-flow"})


if __name__ == "__main__":
    unittest.main()
