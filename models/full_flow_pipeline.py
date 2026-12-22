"""Shared UNSW-NB15 preprocessing contract for full-flow binary detection.

The manual form is deliberately not accepted here: this transformer requires
the complete raw UNSW-NB15 flow schema.  It is serialised inside the selected
model pipeline so training and inference use identical feature preparation.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin


RAW_FLOW_FEATURES = (
    "dur", "proto", "service", "state", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "sttl", "dttl", "sload", "dload", "sloss", "dloss", "sinpkt",
    "dinpkt", "sjit", "djit", "swin", "stcpb", "dtcpb", "dwin", "tcprtt",
    "synack", "ackdat", "smean", "dmean", "trans_depth", "response_body_len",
    "ct_srv_src", "ct_state_ttl", "ct_dst_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "is_ftp_login", "ct_ftp_cmd",
    "ct_flw_http_mthd", "ct_src_ltm", "ct_srv_dst", "is_sm_ips_ports",
)
CATEGORICAL_FLOW_FEATURES = ("proto", "service", "state")
NUMERIC_FLOW_FEATURES = tuple(name for name in RAW_FLOW_FEATURES if name not in CATEGORICAL_FLOW_FEATURES)


class UNSWFlowPreprocessor(BaseEstimator, TransformerMixin):
    """Median-impute numerical fields and one-hot encode known flow categories.

    The output column order is learned from the training split and retained in
    ``feature_names_out_``.  Unknown categories at inference produce zeroes
    for the known category columns rather than changing dimensionality.
    """

    def _as_frame(self, values: object) -> pd.DataFrame:
        frame = pd.DataFrame(values).copy()
        missing = [name for name in RAW_FLOW_FEATURES if name not in frame]
        extra = [name for name in frame if name not in RAW_FLOW_FEATURES]
        if missing or extra:
            raise ValueError(
                "Full-flow input must contain exactly the raw UNSW-NB15 schema; "
                f"missing={missing}, unexpected={extra}"
            )
        return frame.loc[:, RAW_FLOW_FEATURES]

    def _clean_raw_frame(self, values: object, fitting: bool) -> pd.DataFrame:
        frame = self._as_frame(values)
        for name in NUMERIC_FLOW_FEATURES:
            numeric = pd.to_numeric(frame[name], errors="coerce").replace([np.inf, -np.inf], np.nan)
            if fitting:
                self.numeric_medians_[name] = float(numeric.median()) if numeric.notna().any() else 0.0
            frame[name] = numeric.fillna(self.numeric_medians_[name]).astype(float)
        for name in CATEGORICAL_FLOW_FEATURES:
            frame[name] = frame[name].fillna("__missing__").astype(str).str.strip().str.lower()
        return frame

    def fit(self, values: object, y: object = None):
        self.feature_names_in_ = np.asarray(RAW_FLOW_FEATURES, dtype=object)
        self.numeric_medians_ = {}
        cleaned = self._clean_raw_frame(values, fitting=True)
        encoded = pd.get_dummies(cleaned, columns=list(CATEGORICAL_FLOW_FEATURES), dtype=float)
        self.feature_names_out_ = np.asarray(encoded.columns, dtype=object)
        return self

    def transform(self, values: object) -> pd.DataFrame:
        if not hasattr(self, "feature_names_out_"):
            raise ValueError("UNSWFlowPreprocessor must be fitted before transform.")
        cleaned = self._clean_raw_frame(values, fitting=False)
        encoded = pd.get_dummies(cleaned, columns=list(CATEGORICAL_FLOW_FEATURES), dtype=float)
        return encoded.reindex(columns=self.feature_names_out_, fill_value=0.0).astype(float)

    def get_feature_names_out(self, input_features: object = None) -> np.ndarray:
        if not hasattr(self, "feature_names_out_"):
            raise ValueError("UNSWFlowPreprocessor must be fitted before feature names are available.")
        return self.feature_names_out_.copy()
