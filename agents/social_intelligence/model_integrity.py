"""Integrity controls for persisted, executable ML model bundles.

``joblib`` files are executable Python serialisations and must be treated as
trusted deployment artifacts.  The loader therefore validates a SHA-256
manifest before loading either model.  Production additionally requires an
HMAC signature over the manifest, keyed outside the model directory.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any


INTEGRITY_FILE = "integrity.json"
MODEL_FILES = ("metadata.json", "random_forest_calibrated.joblib", "xgboost_calibrated.joblib")


def _canonical_files(files: dict[str, str]) -> bytes:
    return json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_manifest(bundle_dir: Path, signing_key: str | None = None) -> dict[str, Any]:
    """Create the manifest only after every bundle artifact is finalised."""
    files = {name: sha256_file(bundle_dir / name) for name in MODEL_FILES}
    manifest: dict[str, Any] = {"schema_version": 1, "algorithm": "sha256", "files": files}
    if signing_key:
        manifest["hmac_sha256"] = hmac.new(
            signing_key.encode("utf-8"), _canonical_files(files), hashlib.sha256,
        ).hexdigest()
    with (bundle_dir / INTEGRITY_FILE).open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(manifest, handle, sort_keys=True, indent=2)
        handle.write("\n")
    return manifest


def validate_manifest(bundle_dir: Path, deployment_env: str | None = None, signing_key: str | None = None) -> dict[str, Any]:
    """Validate all loadable artifacts before any unsafe deserialisation.

    A plain hash manifest protects development and test environments from
    corruption.  A production process refuses an unsigned manifest because an
    attacker able to alter both artifact and manifest could otherwise bypass a
    bare checksum.
    """
    manifest_path = bundle_dir / INTEGRITY_FILE
    try:
        with manifest_path.open("r", encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise ValueError(f"model integrity manifest is unavailable: {type(error).__name__}") from error
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1 or manifest.get("algorithm") != "sha256":
        raise ValueError("model integrity manifest has an unsupported format")
    files = manifest.get("files")
    if not isinstance(files, dict) or set(files) != set(MODEL_FILES):
        raise ValueError("model integrity manifest does not cover the required artifacts")
    for name in MODEL_FILES:
        expected = files.get(name)
        if not isinstance(expected, str) or not hmac.compare_digest(sha256_file(bundle_dir / name), expected.lower()):
            raise ValueError(f"model integrity check failed for {name}")

    production = (deployment_env or os.environ.get("CYBERDEFENSE_ENV", "development")).lower() == "production"
    signature = manifest.get("hmac_sha256")
    if production and not signing_key:
        raise ValueError("SOCIAL_MODEL_INTEGRITY_KEY is required to load a model in production")
    if production and signing_key and len(signing_key) < 32:
        raise ValueError("SOCIAL_MODEL_INTEGRITY_KEY must be at least 32 characters")
    if production and not isinstance(signature, str):
        raise ValueError("production model integrity manifest is unsigned")
    if signature:
        if not signing_key:
            # A signature cannot be verified without the deployment secret.
            # Treat it as unsigned outside production rather than trusting it.
            return {"verified": True, "signed": False, "warning": "integrity signature was not verified because no key is configured"}
        expected_signature = hmac.new(signing_key.encode("utf-8"), _canonical_files(files), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected_signature):
            raise ValueError("model integrity signature does not match")
        return {"verified": True, "signed": True}
    return {"verified": True, "signed": False}
