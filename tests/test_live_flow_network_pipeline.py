"""Regression tests for the collector-compatible binary detector."""

import json
import unittest
from pathlib import Path

import joblib
import pandas as pd

from agents.threat_detection_agent import ThreatDetectionAgent
from models.live_flow_pipeline import LIVE_FLOW_RAW_FEATURES, unsw_records_to_live_flows


ROOT = Path(__file__).resolve().parents[1]
TEST_DATA = ROOT / "dataset" / "UNSW_NB15_testing-set.csv"
MODEL_FILE = ROOT / "models" / "saved" / "live_flow_binary_detector.joblib"
METADATA_FILE = ROOT / "models" / "saved" / "live_flow_binary_detector_metadata.json"


class LiveFlowNetworkPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.metadata = json.loads(METADATA_FILE.read_text(encoding="utf-8"))
        cls.pipeline = joblib.load(MODEL_FILE)
        cls.agent = ThreatDetectionAgent()
        cls.rows = pd.read_csv(TEST_DATA)

    def test_artifact_preserves_the_collector_contract_and_class_mapping(self):
        self.assertEqual(self.metadata["collector_raw_feature_names"], list(LIVE_FLOW_RAW_FEATURES))
        self.assertEqual(self.metadata["class_mapping"], {"0": "Normal", "1": "Attack"})
        self.assertEqual(
            self.pipeline.named_steps["preprocessor"].get_feature_names_out().tolist(),
            self.metadata["derived_feature_names"],
        )

    def test_normal_and_attack_held_out_records_follow_the_saved_probability_policy(self):
        threshold = self.metadata["decision_policy"]["attack_probability_threshold"]
        attack_index = list(self.pipeline.classes_).index(1)
        for label, expected_label in ((0, "Normal"), (1, "Attack")):
            source = self.rows.loc[self.rows["label"] == label].iloc[[0]]
            flow = unsw_records_to_live_flows(source).iloc[0].to_dict()
            attack_probability = self.pipeline.predict_proba(pd.DataFrame([flow], columns=LIVE_FLOW_RAW_FEATURES))[0][attack_index]
            expected_prediction = "Attack" if attack_probability >= threshold else "Normal"
            actual = self.agent.detect_live_flow(flow)
            self.assertEqual(actual["prediction"], expected_prediction)
            self.assertEqual(actual["is_attack"], expected_prediction == "Attack")
            self.assertEqual(actual["attack_probability"], round(float(attack_probability) * 100, 2))
            self.assertEqual(actual["model_name"], self.metadata["selected_model"])

    def test_unknown_protocol_keeps_the_saved_feature_order(self):
        observation = {
            "protocol": "future-protocol",
            "source_bytes": 512,
            "destination_bytes": 256,
            "source_packets": 2,
            "destination_packets": 1,
            "duration_ms": 50,
        }
        transformed = self.pipeline.named_steps["preprocessor"].transform(pd.DataFrame([observation]))
        self.assertEqual(transformed.columns.tolist(), self.metadata["derived_feature_names"])
        result = self.agent.detect_live_flow(observation)
        self.assertIn(result["prediction"], {"Normal", "Attack"})
        self.assertEqual(result["feature_summary"]["total_bytes"], 768)


if __name__ == "__main__":
    unittest.main()
