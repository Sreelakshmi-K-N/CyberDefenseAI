"""Contract tests for the limited manual binary-assessment model."""

import unittest

import joblib
import numpy as np
import pandas as pd

from agents.threat_detection_agent import ThreatDetectionAgent
from models.manual_model_features import MANUAL_FEATURE_NAMES, build_manual_features


class RecordingManualModel:
    """A deterministic model double that records exactly what inference receives."""

    classes_ = np.array([1, 0])

    def __init__(self):
        self.predict_input = None
        self.probability_input = None

    def predict(self, data):
        self.predict_input = data.copy()
        return np.array([0])

    def predict_proba(self, data):
        self.probability_input = data.copy()
        # The positions deliberately follow classes_ ([Attack, Normal]).
        return np.array([[0.25, 0.75]])


class ManualModelPipelineTests(unittest.TestCase):
    @staticmethod
    def _manual_observation():
        return {
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "packet_size": 512,
            "protocol": "tcp",
        }

    def _agent_with_manual_model(self, model):
        # Keep this test focused on inference.  Initialising the agent is a
        # separate artifact-loading concern covered by application smoke tests.
        agent = ThreatDetectionAgent.__new__(ThreatDetectionAgent)
        agent.manual_model = model
        agent.model = None
        return agent

    def test_manual_feature_builder_uses_the_training_order_and_one_hot_protocol(self):
        vector = build_manual_features(512, "TCP")

        self.assertEqual(vector.columns.tolist(), MANUAL_FEATURE_NAMES)
        self.assertEqual(vector.iloc[0].to_dict(), {
            "packet_size": 512.0,
            "proto_tcp": 1.0,
            "proto_udp": 0.0,
            "proto_icmp": 0.0,
            "proto_other": 0.0,
        })

    def test_manual_observation_reaches_the_model_and_uses_class_labels_for_probabilities(self):
        model = RecordingManualModel()
        result = self._agent_with_manual_model(model).detect_threat(self._manual_observation())
        expected = build_manual_features(512, "tcp")

        pd.testing.assert_frame_equal(model.predict_input, expected)
        pd.testing.assert_frame_equal(model.probability_input, expected)
        self.assertEqual(result["prediction"], "Normal")
        self.assertFalse(result["is_attack"])
        self.assertEqual(result["confidence"], 75.0)
        self.assertEqual(result["confidence_type"], "raw_model_class_probability")
        self.assertEqual(result["probabilities"], {"1": 25.0, "0": 75.0})

    def test_saved_manual_model_result_matches_its_raw_prediction_and_probabilities(self):
        model = joblib.load("models/saved/manual_threat_detection_model.pkl")
        model.n_jobs = 1
        observation = self._manual_observation()
        vector = build_manual_features(observation["packet_size"], observation["protocol"])
        raw_prediction = int(model.predict(vector)[0])
        raw_probabilities = dict(zip(model.classes_.tolist(), model.predict_proba(vector)[0].tolist()))

        result = self._agent_with_manual_model(model).detect_threat(observation)

        self.assertEqual(result["prediction"], "Attack" if raw_prediction == 1 else "Normal")
        self.assertEqual(result["is_attack"], raw_prediction == 1)
        self.assertEqual(result["confidence"], round(raw_probabilities[raw_prediction] * 100, 2))
        self.assertEqual(
            result["probabilities"],
            {str(label): round(probability * 100, 2) for label, probability in raw_probabilities.items()},
        )


if __name__ == "__main__":
    unittest.main()
