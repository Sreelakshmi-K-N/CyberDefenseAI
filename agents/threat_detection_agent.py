"""Inference adapter for the UNSW-NB15 binary threat-detection model.

The model was trained on engineered UNSW-NB15 features, not on the four raw
fields entered on the manual-analysis page.  This module is the single place
where a manual observation is converted to that training schema.
"""

from pathlib import Path
import json
import logging
import math

import joblib
import pandas as pd
from models.full_flow_pipeline import RAW_FLOW_FEATURES
from models.live_flow_pipeline import LIVE_FLOW_RAW_FEATURES
from models.manual_model_features import build_manual_features


LOGGER = logging.getLogger(__name__)
PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODEL_PATH = PROJECT_ROOT / "models" / "saved" / "threat_detection_model.pkl"
FEATURE_NAMES_PATH = PROJECT_ROOT / "models" / "saved" / "feature_names.pkl"
MANUAL_MODEL_PATH = PROJECT_ROOT / "models" / "saved" / "manual_threat_detection_model.pkl"
MANUAL_FEATURE_NAMES_PATH = PROJECT_ROOT / "models" / "saved" / "manual_feature_names.pkl"
FULL_FLOW_MODEL_PATH = PROJECT_ROOT / "models" / "saved" / "full_flow_binary_detector.joblib"
FULL_FLOW_METADATA_PATH = PROJECT_ROOT / "models" / "saved" / "full_flow_binary_detector_metadata.json"
LIVE_FLOW_MODEL_PATH = PROJECT_ROOT / "models" / "saved" / "live_flow_binary_detector.joblib"
LIVE_FLOW_METADATA_PATH = PROJECT_ROOT / "models" / "saved" / "live_flow_binary_detector_metadata.json"


class ThreatDetectionAgent:
    """Run binary threat detection with the exact training feature schema."""

    def __init__(self):
        # Fix: resolve paths from this source file, so Flask can be started from
        # any working directory without loading a different/missing artifact.
        self.model = joblib.load(MODEL_PATH)
        self.feature_names = joblib.load(FEATURE_NAMES_PATH)
        self.manual_model = joblib.load(MANUAL_MODEL_PATH)
        self.manual_feature_names = joblib.load(MANUAL_FEATURE_NAMES_PATH)

        # Fix: the saved model was trained with n_jobs=-1.  One process per
        # prediction is reliable in constrained Windows/Flask environments.
        for model in (self.model, self.manual_model):
            if hasattr(model, "n_jobs"):
                model.n_jobs = 1

        model_features = list(getattr(self.model, "feature_names_in_", []))
        if model_features and model_features != self.feature_names:
            raise ValueError("Saved feature_names.pkl does not match the model feature order")
        if getattr(self.model, "n_features_in_", len(self.feature_names)) != len(self.feature_names):
            raise ValueError("Saved model and feature_names.pkl have different feature counts")
        if set(self.model.classes_) != {0, 1}:
            raise ValueError(f"Binary detector must contain classes 0 and 1; got {self.model.classes_!r}")
        if list(self.manual_model.feature_names_in_) != self.manual_feature_names:
            raise ValueError("Saved manual feature names do not match the manual model feature order")
        if set(self.manual_model.classes_) != {0, 1}:
            raise ValueError(f"Manual detector must contain classes 0 and 1; got {self.manual_model.classes_!r}")

        # The selected full-flow detector is optional so a corrupt or missing
        # replacement artifact cannot take down manual assessment or the
        # compatible legacy 194-feature detector.
        self.full_flow_pipeline = None
        self.full_flow_metadata = {}
        self.full_flow_load_error = None
        self.full_flow_raw_feature_names = tuple(RAW_FLOW_FEATURES)
        try:
            with FULL_FLOW_METADATA_PATH.open(encoding="utf-8") as metadata_file:
                metadata = json.load(metadata_file)
            raw_feature_names = tuple(metadata["raw_feature_names"])
            if raw_feature_names != tuple(RAW_FLOW_FEATURES):
                raise ValueError("Full-flow metadata raw feature order does not match the UNSW contract")
            pipeline = joblib.load(FULL_FLOW_MODEL_PATH)
            classifier = pipeline.named_steps["classifier"]
            preprocessor = pipeline.named_steps["preprocessor"]
            if set(classifier.classes_) != {0, 1}:
                raise ValueError(f"Full-flow detector must contain classes 0 and 1; got {classifier.classes_!r}")
            if list(preprocessor.get_feature_names_out()) != metadata["transformed_feature_names"]:
                raise ValueError("Full-flow metadata transformed feature order does not match the saved pipeline")
            if metadata.get("class_mapping") != {"0": "Normal", "1": "Attack"}:
                raise ValueError("Full-flow metadata class mapping is invalid")
            decision_threshold = float(metadata["decision_policy"]["attack_probability_threshold"])
            if not 0 < decision_threshold <= 1 or not math.isfinite(decision_threshold):
                raise ValueError("Full-flow metadata decision threshold is invalid")
            self.full_flow_pipeline = pipeline
            self.full_flow_metadata = metadata
        except Exception as error:
            self.full_flow_load_error = str(error)
            LOGGER.warning("Full-flow binary detector is unavailable: %s", error)

        # A header-only live observation must use a model trained on exactly
        # its own collector fields, never the manual five-feature model.
        self.live_flow_pipeline = None
        self.live_flow_metadata = {}
        self.live_flow_load_error = None
        self.live_flow_raw_feature_names = tuple(LIVE_FLOW_RAW_FEATURES)
        try:
            with LIVE_FLOW_METADATA_PATH.open(encoding="utf-8") as metadata_file:
                metadata = json.load(metadata_file)
            raw_feature_names = tuple(metadata["collector_raw_feature_names"])
            if raw_feature_names != self.live_flow_raw_feature_names:
                raise ValueError("Live-flow metadata collector feature order does not match the collector contract")
            pipeline = joblib.load(LIVE_FLOW_MODEL_PATH)
            classifier = pipeline.named_steps["classifier"]
            preprocessor = pipeline.named_steps["preprocessor"]
            if hasattr(classifier, "n_jobs"):
                classifier.n_jobs = 1
            if set(classifier.classes_) != {0, 1}:
                raise ValueError(f"Live-flow detector must contain classes 0 and 1; got {classifier.classes_!r}")
            if list(preprocessor.get_feature_names_out()) != metadata["derived_feature_names"]:
                raise ValueError("Live-flow metadata feature order does not match the saved pipeline")
            if metadata.get("class_mapping") != {"0": "Normal", "1": "Attack"}:
                raise ValueError("Live-flow metadata class mapping is invalid")
            decision_threshold = float(metadata["decision_policy"]["attack_probability_threshold"])
            if not 0 < decision_threshold <= 1 or not math.isfinite(decision_threshold):
                raise ValueError("Live-flow metadata decision threshold is invalid")
            self.live_flow_pipeline = pipeline
            self.live_flow_metadata = metadata
        except Exception as error:
            self.live_flow_load_error = str(error)
            LOGGER.warning("Live-flow binary detector is unavailable: %s", error)

        LOGGER.info(
            "Threat model loaded: %s; classes=%s; features=%d",
            type(self.model).__name__, self.model.classes_.tolist(), len(self.feature_names),
        )

    @property
    def full_flow_available(self):
        return self.full_flow_pipeline is not None

    @property
    def live_flow_available(self):
        return self.live_flow_pipeline is not None

    def is_raw_full_flow(self, network_data):
        """Whether a record has the complete raw UNSW-NB15 inference schema."""
        return set(network_data) == set(getattr(self, "full_flow_raw_feature_names", RAW_FLOW_FEATURES))

    def full_flow_status(self):
        """Expose availability without leaking model internals to callers."""
        if not self.full_flow_available:
            return {"available": False, "reason": self.full_flow_load_error or "artifact unavailable"}
        return {
            "available": True,
            "model": self.full_flow_metadata.get("selected_model"),
            "raw_feature_count": len(self.full_flow_raw_feature_names),
            "transformed_feature_count": self.full_flow_metadata.get("transformed_feature_count"),
            "attack_probability_threshold": self.full_flow_metadata.get("decision_policy", {}).get("attack_probability_threshold"),
            "artifact_version": self.full_flow_metadata.get("artifact_version"),
        }

    def live_flow_status(self):
        """Report the separately evaluated collector model without model data."""
        if not self.live_flow_available:
            return {"available": False, "reason": self.live_flow_load_error or "artifact unavailable"}
        return {
            "available": True,
            "model": self.live_flow_metadata.get("selected_model"),
            "raw_feature_count": len(self.live_flow_raw_feature_names),
            "derived_feature_count": self.live_flow_metadata.get("derived_feature_count"),
            "attack_probability_threshold": self.live_flow_metadata.get("decision_policy", {}).get("attack_probability_threshold"),
            "artifact_version": self.live_flow_metadata.get("artifact_version"),
        }

    def detect_live_flow(self, observation):
        """Screen one validated header-only collector flow with its own model."""
        if not self.live_flow_available:
            raise RuntimeError("The live-flow detector is unavailable.")
        missing = [name for name in self.live_flow_raw_feature_names if name not in observation]
        if missing:
            raise ValueError(f"Live-flow observation is missing required features: {missing}")
        data = pd.DataFrame(
            [[observation[name] for name in self.live_flow_raw_feature_names]],
            columns=self.live_flow_raw_feature_names,
        )
        model = self.live_flow_pipeline
        probabilities = model.predict_proba(data)[0]
        probability_by_class = dict(zip(model.classes_.tolist(), probabilities.tolist()))
        decision_threshold = float(self.live_flow_metadata["decision_policy"]["attack_probability_threshold"])
        prediction = 1 if probability_by_class[1] >= decision_threshold else 0
        is_attack = prediction == 1
        total_bytes = int(observation["source_bytes"]) + int(observation["destination_bytes"])
        total_packets = int(observation["source_packets"]) + int(observation["destination_packets"])
        duration_ms = int(observation["duration_ms"])
        return {
            "prediction": "Attack" if is_attack else "Normal",
            "is_attack": is_attack,
            "confidence": round(float(probability_by_class[prediction]) * 100, 2),
            "confidence_type": "raw_model_class_probability",
            "attack_probability": round(float(probability_by_class[1]) * 100, 2),
            "input_schema": "live-header-flow-v1",
            "model_name": self.live_flow_metadata.get("selected_model"),
            "attack_probability_threshold": decision_threshold,
            "model_classes": model.classes_.tolist(),
            "probabilities": {str(label): round(float(value) * 100, 2) for label, value in probability_by_class.items()},
            "review_recommended": is_attack,
            "display_label": "Potential attack — review" if is_attack else "No suspicious pattern found",
            "feature_summary": {
                "protocol": str(observation["protocol"]),
                "duration_ms": duration_ms,
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "mean_packet_bytes": round(total_bytes / max(total_packets, 1), 2),
            },
        }

    def auxiliary_features_for_raw_full_flow(self, network_data):
        """Transform a raw flow for the separate legacy category classifier.

        The category model was trained with the former 194-column schema.  A
        case-insensitive name reconciliation is required because its original
        preprocessing retained upper-case UNSW state names while the shared
        inference preprocessor normalises categorical text.  Values are not
        invented or re-ordered.
        """
        if not self.full_flow_available or not self.is_raw_full_flow(network_data):
            raise ValueError("A loaded full-flow model and complete raw flow are required.")
        raw = pd.DataFrame([[network_data[name] for name in self.full_flow_raw_feature_names]], columns=self.full_flow_raw_feature_names)
        transformed = self.full_flow_pipeline.named_steps["preprocessor"].transform(raw).copy()
        canonical_names = {name.lower(): name for name in self.feature_names}
        reconciled_names = [canonical_names.get(name.lower(), name) for name in transformed.columns]
        if len(set(reconciled_names)) != len(reconciled_names) or set(reconciled_names) != set(self.feature_names):
            raise ValueError("Full-flow preprocessing cannot be reconciled with the category-model schema")
        transformed.columns = reconciled_names
        return transformed.reindex(columns=self.feature_names, fill_value=0.0).iloc[0].to_dict()

    def _legacy_manual_traffic_to_features(self, network_data):
        """Build one UNSW-NB15-compatible row from a manual packet observation.

        UNSW-NB15 has no source/destination IP columns, so IPs remain metadata
        and are deliberately not silently injected into unrelated numerical
        features.  One manual packet maps to the corresponding packet/byte
        fields.  Unknown flow statistics remain zero, exactly as missing
        one-hot columns were filled during training preprocessing.
        """
        packet_size = int(network_data["packet_size"])
        protocol = str(network_data["protocol"]).strip().lower()

        # Fix: initialize the complete training schema in its saved order.
        # This prevents the old all-zero reindexing bug and preserves ordering.
        values = {name: 0.0 for name in self.feature_names}

        # Fix: derive only features that a single packet can support.  Training
        # used these numerical values directly; it did not use a scaler.
        values.update({
            "dur": 0.0,
            "spkts": 1.0,
            "dpkts": 0.0,
            "sbytes": float(packet_size),
            "dbytes": 0.0,
            "smean": float(packet_size),
            "dmean": 0.0,
            "service_-": 1.0,
            "state_INT": 1.0,
        })

        # Fix: reproduce pd.get_dummies' column naming used in preprocessing.
        # Only add a category if it was present in the model's training schema.
        protocol_column = f"proto_{protocol}"
        if protocol_column in values:
            values[protocol_column] = 1.0
        elif "proto_other" in values:
            values["proto_other"] = 1.0

        return pd.DataFrame([[values[name] for name in self.feature_names]], columns=self.feature_names)

    def _to_model_features(self, network_data):
        """Prepare an already-engineered legacy 194-feature traffic record."""
        data = pd.DataFrame([network_data]).reindex(columns=self.feature_names, fill_value=0)
        return data.apply(pd.to_numeric, errors="coerce").fillna(0.0)

    def detect_threat(self, network_data):
        """Predict Normal (0) or Attack (1) without logging submitted traffic.

        ``confidence`` is retained for the API contract but is the raw
        probability for the assigned class, not a calibrated likelihood that
        traffic is benign or malicious.  The attack probability and decision
        threshold are returned alongside it so clients do not have to infer
        the binary policy from class-array order.
        """
        manual_fields = {"source_ip", "destination_ip", "packet_size", "protocol"}
        is_manual_request = manual_fields.issubset(network_data)
        is_raw_full_flow = self.is_raw_full_flow(network_data)
        if is_manual_request:
            # The manual page uses its dedicated five-feature model rather
            # than manufacturing the absent flow fields required by full flow.
            data = build_manual_features(network_data["packet_size"], network_data["protocol"])
            model = self.manual_model
            input_schema = "manual-five-feature"
        elif is_raw_full_flow:
            if not self.full_flow_available:
                raise RuntimeError("The selected full-flow detector is unavailable.")
            data = pd.DataFrame(
                [[network_data[name] for name in self.full_flow_raw_feature_names]],
                columns=self.full_flow_raw_feature_names,
            )
            model = self.full_flow_pipeline
            input_schema = "raw-unsw-full-flow"
        else:
            data = self._to_model_features(network_data)
            model = self.model
            input_schema = "legacy-preprocessed-full-flow"

        probabilities = model.predict_proba(data)[0]
        probability_by_class = dict(zip(model.classes_.tolist(), probabilities.tolist()))
        if is_raw_full_flow:
            decision_threshold = float(self.full_flow_metadata["decision_policy"]["attack_probability_threshold"])
            prediction = 1 if probability_by_class[1] >= decision_threshold else 0
        else:
            decision_threshold = None
            prediction = model.predict(data)[0]
        LOGGER.debug("Threat prediction completed model=%s manual=%s", type(model).__name__, is_manual_request)

        # Fix: resolve probabilities by the model's class labels, never by a
        # hard-coded array offset such as probabilities[1].
        is_attack = int(prediction) == 1
        confidence = probability_by_class[int(prediction)]
        return {
            "prediction": "Attack" if is_attack else "Normal",
            "is_attack": is_attack,
            "confidence": round(float(confidence) * 100, 2),
            "confidence_type": "raw_model_class_probability",
            "attack_probability": round(float(probability_by_class[1]) * 100, 2),
            "input_schema": input_schema,
            "model_name": self.full_flow_metadata.get("selected_model") if is_raw_full_flow else type(model).__name__,
            "attack_probability_threshold": decision_threshold,
            "model_classes": model.classes_.tolist(),
            "probabilities": {str(label): round(float(value) * 100, 2) for label, value in probability_by_class.items()},
        }


if __name__ == "__main__":
    agent = ThreatDetectionAgent()
    print(agent.detect_threat({
        "source_ip": "192.168.1.10",
        "destination_ip": "8.8.8.8",
        "packet_size": 512,
        "protocol": "tcp",
    }))
