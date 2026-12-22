"""Feature contract shared by manual-model training and Flask inference."""

import pandas as pd


# The manual form can truthfully provide only a packet size and a protocol.
# Source/destination IP addresses do not exist in UNSW-NB15 and are retained as
# UI/audit metadata rather than pretending they were training features.
MANUAL_FEATURE_NAMES = [
    "packet_size",
    "proto_tcp",
    "proto_udp",
    "proto_icmp",
    "proto_other",
]


def build_manual_features(packet_size, protocol):
    """Return the exact ordered, one-hot-encoded row used for manual training."""
    normalized_protocol = str(protocol).strip().lower()
    if normalized_protocol not in {"tcp", "udp", "icmp"}:
        normalized_protocol = "other"

    # Fix: train and inference call this same function, so protocol encoding
    # and feature order cannot silently diverge.
    values = {name: 0.0 for name in MANUAL_FEATURE_NAMES}
    values["packet_size"] = float(packet_size)
    values[f"proto_{normalized_protocol}"] = 1.0
    return pd.DataFrame([[values[name] for name in MANUAL_FEATURE_NAMES]], columns=MANUAL_FEATURE_NAMES)
