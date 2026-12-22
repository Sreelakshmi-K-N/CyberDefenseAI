"""Feature contract shared by live-flow training and collector inference.

The local collector deliberately sends a small, privacy-preserving header-only
summary.  This module uses only fields that both the collector and the UNSW-
NB15 records can supply.  It does not manufacture ports, TCP state, payload,
or host-history features that are absent from one side of that contract.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin


LIVE_FLOW_RAW_FEATURES = (
    "protocol",
    "source_bytes",
    "destination_bytes",
    "source_packets",
    "destination_packets",
    "duration_ms",
)


def unsw_records_to_live_flows(records: pd.DataFrame) -> pd.DataFrame:
    """Map only semantically compatible UNSW-NB15 fields to collector fields."""
    required = {"dur", "proto", "spkts", "dpkts", "sbytes", "dbytes"}
    missing = sorted(required - set(records.columns))
    if missing:
        raise ValueError(f"UNSW records are missing fields required for live-flow training: {missing}")
    return pd.DataFrame({
        "protocol": records["proto"],
        "source_bytes": records["sbytes"],
        "destination_bytes": records["dbytes"],
        "source_packets": records["spkts"],
        "destination_packets": records["dpkts"],
        "duration_ms": pd.to_numeric(records["dur"], errors="coerce") * 1000.0,
    }, index=records.index)


class LiveFlowPreprocessor(BaseEstimator, TransformerMixin):
    """Create fixed, header-only, direction-independent live-flow features.

    The source direction of a passive capture can be a reply if capture starts
    mid-connection.  Totals and absolute directional imbalance avoid assuming
    that the first observed endpoint is the connection initiator.
    """

    _NUMERIC = (
        "source_bytes", "destination_bytes", "source_packets",
        "destination_packets", "duration_ms",
    )
    _LIMITS = {
        "source_bytes": (1.0, 10_000_000.0),
        "destination_bytes": (0.0, 10_000_000.0),
        "source_packets": (1.0, 10_000.0),
        "destination_packets": (0.0, 10_000.0),
        "duration_ms": (0.0, 300_000.0),
    }

    @staticmethod
    def _as_frame(values: object) -> pd.DataFrame:
        frame = pd.DataFrame(values).copy()
        missing = [name for name in LIVE_FLOW_RAW_FEATURES if name not in frame]
        extra = [name for name in frame if name not in LIVE_FLOW_RAW_FEATURES]
        if missing or extra:
            raise ValueError(
                "Live-flow input must contain exactly the collector feature schema; "
                f"missing={missing}, unexpected={extra}"
            )
        return frame.loc[:, LIVE_FLOW_RAW_FEATURES]

    def _clean(self, values: object, fitting: bool) -> pd.DataFrame:
        frame = self._as_frame(values)
        for name in self._NUMERIC:
            numeric = pd.to_numeric(frame[name], errors="coerce").replace([np.inf, -np.inf], np.nan)
            if fitting:
                self.numeric_medians_[name] = float(numeric.median()) if numeric.notna().any() else 0.0
            minimum, maximum = self._LIMITS[name]
            frame[name] = numeric.fillna(self.numeric_medians_[name]).clip(minimum, maximum).astype(float)
        frame["protocol"] = frame["protocol"].fillna("other").astype(str).str.strip().str.lower()
        return frame

    @staticmethod
    def _derive(frame: pd.DataFrame) -> pd.DataFrame:
        total_bytes = frame["source_bytes"] + frame["destination_bytes"]
        total_packets = frame["source_packets"] + frame["destination_packets"]
        safe_packet_total = total_packets.clip(lower=1.0)
        safe_byte_total = total_bytes.clip(lower=1.0)
        seconds = (frame["duration_ms"] / 1000.0).clip(lower=0.001)
        derived = pd.DataFrame({
            "duration_ms": frame["duration_ms"],
            "total_bytes": total_bytes,
            "total_packets": total_packets,
            "mean_packet_bytes": total_bytes / safe_packet_total,
            "byte_direction_imbalance": (frame["source_bytes"] - frame["destination_bytes"]).abs() / safe_byte_total,
            "packet_direction_imbalance": (frame["source_packets"] - frame["destination_packets"]).abs() / safe_packet_total,
            "packet_rate_per_second": total_packets / seconds,
            "protocol": frame["protocol"],
        }, index=frame.index)
        return pd.get_dummies(derived, columns=["protocol"], dtype=float)

    def fit(self, values: object, y: object = None):
        self.feature_names_in_ = np.asarray(LIVE_FLOW_RAW_FEATURES, dtype=object)
        self.numeric_medians_ = {}
        encoded = self._derive(self._clean(values, fitting=True))
        self.feature_names_out_ = np.asarray(encoded.columns, dtype=object)
        return self

    def transform(self, values: object) -> pd.DataFrame:
        if not hasattr(self, "feature_names_out_"):
            raise ValueError("LiveFlowPreprocessor must be fitted before transform.")
        encoded = self._derive(self._clean(values, fitting=False))
        return encoded.reindex(columns=self.feature_names_out_, fill_value=0.0).astype(float)

    def get_feature_names_out(self, input_features: object = None) -> np.ndarray:
        if not hasattr(self, "feature_names_out_"):
            raise ValueError("LiveFlowPreprocessor must be fitted before feature names are available.")
        return self.feature_names_out_.copy()
