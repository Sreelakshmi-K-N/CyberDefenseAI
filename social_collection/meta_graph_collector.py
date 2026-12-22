"""Build manually-labelled social-security datasets from authorised Meta data.

Only the official Meta Graph API is used. The collector reads data from
Facebook Pages and Page-linked Instagram professional accounts that the
configured Meta user has authorised. It never scrapes public profiles, does
not collect comments or private messages, and never assigns fake/malicious
labels. Every collected row stays in an ``*_unlabelled.csv`` dataset until a
reviewer adds a manual label and supporting evidence.

Run a non-mutating configuration and permission check first::

    python -m social_collection.meta_graph_collector --check

Then, after review of the reported permissions and account scope::

    python -m social_collection.meta_graph_collector --collect --limit 100

Required environment variables are documented in ``.env.example``. Access
tokens are deliberately never printed, written to CSV, or included in errors.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import statistics
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import urlopen
from uuid import uuid4

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agents.social_intelligence.url_features import (  # noqa: E402
    URL_FEATURES,
    extract_url_features,
    extract_urls,
    normalise_url,
)


DATASET_DIR = PROJECT_ROOT / "dataset" / "social_media"
STATUS_FILE = DATASET_DIR / "collection_status.json"
GRAPH_HOST = "https://graph.facebook.com"
# Page profile and owned-post reads are deliberately restricted to the
# documented Page-owned-data scope. Do not downgrade this list to attempt
# broader public-content collection.
REQUIRED_PAGE_PERMISSIONS = {"pages_show_list", "pages_read_engagement", "pages_read_user_content"}
REQUIRED_INSTAGRAM_PERMISSIONS = {"instagram_basic", "pages_read_engagement"}
LABEL_FIELDS = ("manual_label", "label_evidence", "annotation_status", "annotation_reviewed_at")


ACCOUNT_FIELDS = (
    "record_id", "platform", "data_source", "source_object_type",
    "source_object_id", "account_id", "account_name", "username", "biography",
    "category", "followers_count", "following_count", "media_count", "website",
    "source_created_at", "source_url", "collection_timestamp", "collection_run_id",
    "missing_fields", *LABEL_FIELDS,
)
CONTENT_FIELDS = (
    "record_id", "platform", "data_source", "source_object_type",
    "source_object_id", "account_id", "content_text", "content_length",
    "content_type", "media_product_type", "reaction_count", "comment_count",
    "share_count", "extracted_url_count", "source_created_at", "source_url",
    "collection_timestamp", "collection_run_id", "missing_fields", *LABEL_FIELDS,
)
BEHAVIOUR_FIELDS = (
    "record_id", "platform", "data_source", "source_object_type",
    "source_object_id", "account_id", "observation_date", "observed_item_count",
    "first_observed_content_at", "last_observed_content_at", "reaction_count_total",
    "reaction_count_median", "comment_count_total", "share_count_total",
    "content_with_url_count", "collection_timestamp", "collection_run_id",
    "missing_fields", *LABEL_FIELDS,
)
URL_FIELDS = (
    "record_id", "platform", "data_source", "source_object_type",
    "source_object_id", "account_id", "url", "url_source", "source_created_at",
    "source_url", "collection_timestamp", "collection_run_id", "missing_fields",
    *URL_FEATURES, *LABEL_FIELDS,
)

DATASETS = {
    "accounts": (DATASET_DIR / "fake_suspicious_accounts_unlabelled.csv", ACCOUNT_FIELDS),
    "content": (DATASET_DIR / "malicious_content_unlabelled.csv", CONTENT_FIELDS),
    "behaviour": (DATASET_DIR / "suspicious_behaviour_unlabelled.csv", BEHAVIOUR_FIELDS),
    "urls": (DATASET_DIR / "phishing_urls_unlabelled.csv", URL_FIELDS),
}


class MetaCollectionError(RuntimeError):
    """A safe, token-free error from the Meta collection boundary."""


@dataclass(frozen=True)
class CollectorConfig:
    access_token: str
    graph_version: str
    page_ids: frozenset[str]
    instagram_account_ids: frozenset[str]
    limit: int
    timeout_seconds: int

    @classmethod
    def from_environment(cls, *, limit_override: int | None = None) -> "CollectorConfig":
        load_dotenv(PROJECT_ROOT / ".env", override=False)
        access_token = os.environ.get("META_GRAPH_ACCESS_TOKEN", "").strip()
        if not access_token:
            raise MetaCollectionError(
                "META_GRAPH_ACCESS_TOKEN is not configured. Add a Meta user access token with the required permissions to .env."
            )
        try:
            configured_limit = int(os.environ.get("META_COLLECTION_LIMIT", "100"))
            timeout_seconds = int(os.environ.get("META_COLLECTION_TIMEOUT_SECONDS", "20"))
        except ValueError as error:
            raise MetaCollectionError("META_COLLECTION_LIMIT and META_COLLECTION_TIMEOUT_SECONDS must be integers.") from error
        limit = limit_override if limit_override is not None else configured_limit
        if not 1 <= limit <= 100:
            raise MetaCollectionError("Collection limit must be between 1 and 100.")
        if not 5 <= timeout_seconds <= 60:
            raise MetaCollectionError("META_COLLECTION_TIMEOUT_SECONDS must be between 5 and 60.")
        return cls(
            access_token=access_token,
            graph_version=os.environ.get("META_GRAPH_API_VERSION", "v27.0").strip() or "v27.0",
            page_ids=_csv_environment_set("META_FACEBOOK_PAGE_IDS"),
            instagram_account_ids=_csv_environment_set("META_INSTAGRAM_ACCOUNT_IDS"),
            limit=limit,
            timeout_seconds=timeout_seconds,
        )


def _csv_environment_set(name: str) -> frozenset[str]:
    return frozenset(value.strip() for value in os.environ.get(name, "").split(",") if value.strip())


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_error(error: HTTPError) -> str:
    """Return Meta's public error details without leaking token-bearing URLs."""
    try:
        payload = json.loads(error.read().decode("utf-8"))
        details = payload.get("error", {}) if isinstance(payload, dict) else {}
        message = str(details.get("message") or "Meta Graph API request failed.")
        code = details.get("code")
        return f"Meta Graph API error {code}: {message}" if code is not None else message
    except (UnicodeDecodeError, json.JSONDecodeError, OSError):
        return f"Meta Graph API returned HTTP {error.code}."


class MetaGraphClient:
    """Minimal HTTPS client; token values never leave this object in output."""

    def __init__(self, config: CollectorConfig):
        self.config = config

    def get(self, path: str, *, params: dict[str, Any] | None = None, token: str | None = None) -> dict[str, Any]:
        request_params = {key: value for key, value in (params or {}).items() if value is not None}
        request_params["access_token"] = token or self.config.access_token
        url = f"{GRAPH_HOST}/{self.config.graph_version}/{path.lstrip('?')}?{urlencode(request_params)}"
        return self._read_json(url)

    def get_paged(self, path: str, *, params: dict[str, Any], token: str) -> list[dict[str, Any]]:
        """Read at most the configured amount, following official Graph pagination."""
        payload = self.get(path, params=params, token=token)
        items: list[dict[str, Any]] = []
        while True:
            items.extend(item for item in payload.get("data", []) if isinstance(item, dict))
            if len(items) >= self.config.limit:
                return items[:self.config.limit]
            next_url = payload.get("paging", {}).get("next") if isinstance(payload.get("paging"), dict) else None
            if not next_url:
                return items
            payload = self._read_json(next_url)

    def _read_json(self, url: str) -> dict[str, Any]:
        try:
            with urlopen(url, timeout=self.config.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except HTTPError as error:
            raise MetaCollectionError(_safe_error(error)) from None
        except (URLError, TimeoutError, OSError) as error:
            raise MetaCollectionError("Unable to reach the Meta Graph API. Check the network and API configuration.") from error
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise MetaCollectionError("Meta Graph API returned an invalid JSON response.") from error
        if not isinstance(payload, dict):
            raise MetaCollectionError("Meta Graph API returned an unexpected response.")
        return payload


def _permission_map(client: MetaGraphClient) -> dict[str, str]:
    payload = client.get("me/permissions")
    return {
        str(item.get("permission")): str(item.get("status"))
        for item in payload.get("data", [])
        if isinstance(item, dict) and item.get("permission")
    }


def preflight(config: CollectorConfig) -> dict[str, Any]:
    """Check granted permissions before discovery or any data collection."""
    permission_status = _permission_map(MetaGraphClient(config))
    granted = {name for name, status in permission_status.items() if status == "granted"}
    missing_page = sorted(REQUIRED_PAGE_PERMISSIONS.difference(granted))
    missing_instagram = sorted(REQUIRED_INSTAGRAM_PERMISSIONS.difference(granted))
    return {
        "checked_at": _now(),
        "graph_api_version": config.graph_version,
        "permission_status": {name: permission_status[name] for name in sorted(permission_status)},
        "facebook_page_collection": {
            "available": not missing_page,
            "required_permissions": sorted(REQUIRED_PAGE_PERMISSIONS),
            "missing_permissions": missing_page,
        },
        "instagram_professional_collection": {
            "available": not missing_instagram,
            "required_permissions": sorted(REQUIRED_INSTAGRAM_PERMISSIONS),
            "missing_permissions": missing_instagram,
        },
        "scope": {
            "facebook": "Authorised Facebook Pages only; no personal-profile or comment collection.",
            "instagram": "Page-linked Instagram professional accounts only; no personal-account or comment collection.",
        },
    }


def _normalise_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def _missing(record: dict[str, Any], fields: Iterable[str]) -> str:
    return ";".join(field for field in fields if not _normalise_value(record.get(field)))


def _record_id(dataset: str, *parts: object) -> str:
    material = "|".join([dataset, *(str(part or "") for part in parts)])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def _unlabelled_fields() -> dict[str, str]:
    return {
        "manual_label": "",
        "label_evidence": "",
        "annotation_status": "unlabelled",
        "annotation_reviewed_at": "",
    }


def _integer(value: Any) -> int | str:
    try:
        return int(value)
    except (TypeError, ValueError):
        return ""


def _count_from_summary(value: Any) -> int | str:
    if isinstance(value, dict):
        summary = value.get("summary")
        if isinstance(summary, dict):
            return _integer(summary.get("total_count"))
    return ""


def _ensure_datasets() -> None:
    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    for path, fields in DATASETS.values():
        if path.exists():
            continue
        with path.open("w", newline="", encoding="utf-8") as handle:
            csv.DictWriter(handle, fieldnames=fields).writeheader()


def _read_rows(path: Path, fields: tuple[str, ...]) -> dict[str, dict[str, str]]:
    if not path.exists():
        return {}
    with path.open("r", newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if tuple(reader.fieldnames or ()) != fields:
            raise MetaCollectionError(f"Dataset schema mismatch in {path.name}; review or migrate it before collection.")
        return {str(row.get("record_id", "")): row for row in reader if row.get("record_id")}


def _upsert_rows(path: Path, fields: tuple[str, ...], rows: Iterable[dict[str, Any]]) -> dict[str, int]:
    existing = _read_rows(path, fields)
    inserted = updated = 0
    for raw in rows:
        record_id = _normalise_value(raw.get("record_id"))
        if not record_id:
            raise MetaCollectionError(f"Collector attempted to write a row without record_id to {path.name}.")
        row = {field: _normalise_value(raw.get(field, "")) for field in fields}
        if record_id in existing:
            # Existing manual annotations are never overwritten by collection.
            for field in LABEL_FIELDS:
                row[field] = existing[record_id].get(field, "")
            updated += 1
        else:
            inserted += 1
        existing[record_id] = row
    temporary_path = path.with_name(path.name + "." + uuid4().hex + ".tmp")
    with temporary_path.open("w", newline="", encoding="utf-8") as temporary:
        writer = csv.DictWriter(temporary, fieldnames=fields)
        writer.writeheader()
        writer.writerows(existing[key] for key in sorted(existing))
    os.replace(temporary_path, path)
    return {"inserted": inserted, "updated": updated, "total": len(existing)}


def _write_status(status: dict[str, Any]) -> None:
    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    temporary = STATUS_FILE.with_name(STATUS_FILE.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(status, handle, indent=2, sort_keys=True)
    os.replace(temporary, STATUS_FILE)


def _discover_accounts(client: MetaGraphClient, config: CollectorConfig) -> list[dict[str, Any]]:
    payload = client.get("me/accounts", params={
        "fields": "id,name,access_token,instagram_business_account{id,username}",
        "limit": 100,
    })
    pages: list[dict[str, Any]] = []
    for page in payload.get("data", []):
        if not isinstance(page, dict) or not page.get("id") or not page.get("access_token"):
            continue
        if config.page_ids and str(page["id"]) not in config.page_ids:
            continue
        pages.append(page)
    if config.page_ids:
        discovered = {str(page["id"]) for page in pages}
        unavailable = sorted(config.page_ids.difference(discovered))
        if unavailable:
            raise MetaCollectionError("Configured Facebook Page IDs are not available to the token: " + ", ".join(unavailable))
    return pages


def _account_row(platform: str, profile: dict[str, Any], run_id: str, collected_at: str) -> dict[str, Any]:
    account_id = _normalise_value(profile.get("id"))
    followers = _integer(profile.get("followers_count", profile.get("fan_count")))
    following = _integer(profile.get("follows_count"))
    media_count = _integer(profile.get("media_count"))
    row = {
        "record_id": _record_id("accounts", platform, account_id),
        "platform": platform,
        "data_source": "Meta Graph API",
        "source_object_type": "instagram_professional_account" if platform == "instagram" else "facebook_page",
        "source_object_id": account_id,
        "account_id": account_id,
        "account_name": profile.get("name"),
        "username": profile.get("username"),
        "biography": profile.get("biography", profile.get("about")),
        "category": profile.get("category"),
        "followers_count": followers,
        "following_count": following,
        "media_count": media_count,
        "website": profile.get("website", profile.get("link")),
        "source_created_at": profile.get("created_time"),
        "source_url": profile.get("permalink", profile.get("link")),
        "collection_timestamp": collected_at,
        "collection_run_id": run_id,
        **_unlabelled_fields(),
    }
    row["missing_fields"] = _missing(row, ("account_name", "followers_count", "website"))
    return row


def _content_row(platform: str, account_id: str, item: dict[str, Any], run_id: str, collected_at: str) -> dict[str, Any]:
    content_text = _normalise_value(item.get("caption", item.get("message")))
    source_id = _normalise_value(item.get("id"))
    reaction_count = _integer(item.get("like_count")) if platform == "instagram" else _count_from_summary(item.get("reactions"))
    comment_count = _integer(item.get("comments_count")) if platform == "instagram" else _count_from_summary(item.get("comments"))
    share_count = "" if platform == "instagram" else _integer(item.get("shares", {}).get("count") if isinstance(item.get("shares"), dict) else None)
    row = {
        "record_id": _record_id("content", platform, source_id),
        "platform": platform,
        "data_source": "Meta Graph API",
        "source_object_type": "instagram_media" if platform == "instagram" else "facebook_page_post",
        "source_object_id": source_id,
        "account_id": account_id,
        "content_text": content_text,
        "content_length": len(content_text) if content_text else "",
        "content_type": item.get("media_type", "post" if platform == "facebook" else ""),
        "media_product_type": item.get("media_product_type"),
        "reaction_count": reaction_count,
        "comment_count": comment_count,
        "share_count": share_count,
        "extracted_url_count": len(extract_urls(content_text)),
        "source_created_at": item.get("timestamp", item.get("created_time")),
        "source_url": item.get("permalink", item.get("permalink_url")),
        "collection_timestamp": collected_at,
        "collection_run_id": run_id,
        **_unlabelled_fields(),
    }
    row["missing_fields"] = _missing(row, ("content_text", "source_created_at"))
    return row


def _url_rows(account: dict[str, Any], contents: Iterable[dict[str, Any]], run_id: str, collected_at: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    platform, account_id = _normalise_value(account["platform"]), _normalise_value(account["account_id"])
    candidates: list[tuple[str, str, str, str, str]] = []
    website = normalise_url(account.get("website"))
    if website:
        candidates.append((website, "account_website", account_id, account.get("source_created_at", ""), account.get("source_url", "")))
    for content in contents:
        for url in extract_urls(content.get("content_text")):
            candidates.append((url, "content_text", _normalise_value(content["source_object_id"]), content.get("source_created_at", ""), content.get("source_url", "")))
    for url, source_kind, source_id, created_at, source_url in candidates:
        features = extract_url_features(url)
        row = {
            "record_id": _record_id("urls", platform, source_id, url),
            "platform": platform,
            "data_source": "Meta Graph API",
            "source_object_type": source_kind,
            "source_object_id": source_id,
            "account_id": account_id,
            "url": url,
            "url_source": source_kind,
            "source_created_at": created_at,
            "source_url": source_url,
            "collection_timestamp": collected_at,
            "collection_run_id": run_id,
            **features,
            **_unlabelled_fields(),
        }
        row["missing_fields"] = _missing(row, ("url", "source_object_id"))
        rows.append(row)
    return rows


def _behaviour_row(account: dict[str, Any], contents: Iterable[dict[str, Any]], run_id: str, collected_at: str) -> dict[str, Any]:
    items = list(contents)
    source_times = sorted(_normalise_value(item.get("source_created_at")) for item in items if _normalise_value(item.get("source_created_at")))
    reactions = [int(item["reaction_count"]) for item in items if _normalise_value(item.get("reaction_count")).isdigit()]
    comments = [int(item["comment_count"]) for item in items if _normalise_value(item.get("comment_count")).isdigit()]
    shares = [int(item["share_count"]) for item in items if _normalise_value(item.get("share_count")).isdigit()]
    observation_date = collected_at[:10]
    row = {
        "record_id": _record_id("behaviour", account["platform"], account["account_id"], observation_date),
        "platform": account["platform"],
        "data_source": "Meta Graph API",
        "source_object_type": "daily_owned_content_snapshot",
        "source_object_id": account["account_id"],
        "account_id": account["account_id"],
        "observation_date": observation_date,
        "observed_item_count": len(items),
        "first_observed_content_at": source_times[0] if source_times else "",
        "last_observed_content_at": source_times[-1] if source_times else "",
        "reaction_count_total": sum(reactions) if reactions else "",
        "reaction_count_median": statistics.median(reactions) if reactions else "",
        "comment_count_total": sum(comments) if comments else "",
        "share_count_total": sum(shares) if shares else "",
        "content_with_url_count": sum(1 for item in items if int(item.get("extracted_url_count") or 0) > 0),
        "collection_timestamp": collected_at,
        "collection_run_id": run_id,
        **_unlabelled_fields(),
    }
    row["missing_fields"] = _missing(row, ("observed_item_count",))
    return row


def collect(config: CollectorConfig) -> dict[str, Any]:
    """Collect permitted data after preflight, then write de-duplicated CSVs."""
    _ensure_datasets()
    permission_report = preflight(config)
    missing = set(permission_report["facebook_page_collection"]["missing_permissions"])
    if missing:
        raise MetaCollectionError("Facebook Page collection cannot start; missing required permissions: " + ", ".join(sorted(missing)))

    client = MetaGraphClient(config)
    run_id, collected_at = "META-" + uuid4().hex[:12].upper(), _now()
    account_rows: list[dict[str, Any]] = []
    content_rows: list[dict[str, Any]] = []
    behaviour_rows: list[dict[str, Any]] = []
    url_rows: list[dict[str, Any]] = []
    platform_counts = {"facebook": 0, "instagram": 0}

    for page in _discover_accounts(client, config):
        page_id, page_token = _normalise_value(page["id"]), _normalise_value(page["access_token"])
        page_profile = client.get(page_id, params={"fields": "id,name,username,about,category,fan_count,followers_count,link"}, token=page_token)
        facebook_account = _account_row("facebook", page_profile, run_id, collected_at)
        account_rows.append(facebook_account)
        page_posts = client.get_paged(
            f"{page_id}/posts",
            params={"fields": "id,message,created_time,permalink_url,shares,reactions.limit(0).summary(true),comments.limit(0).summary(true)", "limit": config.limit},
            token=page_token,
        )
        facebook_contents = [_content_row("facebook", page_id, item, run_id, collected_at) for item in page_posts]
        content_rows.extend(facebook_contents)
        behaviour_rows.append(_behaviour_row(facebook_account, facebook_contents, run_id, collected_at))
        url_rows.extend(_url_rows(facebook_account, facebook_contents, run_id, collected_at))
        platform_counts["facebook"] += len(facebook_contents)

        instagram_link = page.get("instagram_business_account")
        if not permission_report["instagram_professional_collection"]["available"] or not isinstance(instagram_link, dict) or not instagram_link.get("id"):
            continue
        instagram_id = _normalise_value(instagram_link["id"])
        if config.instagram_account_ids and instagram_id not in config.instagram_account_ids:
            continue
        instagram_profile = client.get(instagram_id, params={"fields": "id,username,name,biography,followers_count,follows_count,media_count,website"}, token=page_token)
        instagram_account = _account_row("instagram", instagram_profile, run_id, collected_at)
        account_rows.append(instagram_account)
        instagram_media = client.get_paged(
            f"{instagram_id}/media",
            params={"fields": "id,caption,media_type,media_product_type,timestamp,permalink,like_count,comments_count", "limit": config.limit},
            token=page_token,
        )
        instagram_contents = [_content_row("instagram", instagram_id, item, run_id, collected_at) for item in instagram_media]
        content_rows.extend(instagram_contents)
        behaviour_rows.append(_behaviour_row(instagram_account, instagram_contents, run_id, collected_at))
        url_rows.extend(_url_rows(instagram_account, instagram_contents, run_id, collected_at))
        platform_counts["instagram"] += len(instagram_contents)

    results = {
        "accounts": _upsert_rows(*DATASETS["accounts"], account_rows),
        "content": _upsert_rows(*DATASETS["content"], content_rows),
        "behaviour": _upsert_rows(*DATASETS["behaviour"], behaviour_rows),
        "urls": _upsert_rows(*DATASETS["urls"], url_rows),
    }
    return {
        "status": "completed",
        "completed_at": _now(),
        "collection_run_id": run_id,
        "permissions": permission_report,
        "platform_content_records": platform_counts,
        "datasets": results,
        "label_policy": "All API-collected rows remain unlabelled until manually reviewed with evidence.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect authorised Meta Graph API data into unlabelled CyberDefenseAI datasets.")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true", help="Check Meta configuration and granted permissions without collecting data.")
    action.add_argument("--collect", action="store_true", help="Collect permitted Page and professional-account data after preflight.")
    parser.add_argument("--limit", type=int, help="Maximum owned posts/media per account, from 1 to 100.")
    args = parser.parse_args()

    _ensure_datasets()
    started_at = _now()
    try:
        config = CollectorConfig.from_environment(limit_override=args.limit)
        status = ({"status": "ready", **preflight(config)} if args.check else collect(config))
        status.update({"started_at": started_at, "action": "check" if args.check else "collect"})
        exit_code = 0
    except MetaCollectionError as error:
        status = {
            "status": "blocked",
            "started_at": started_at,
            "completed_at": _now(),
            "action": "check" if args.check else "collect",
            "reason": str(error),
            "datasets": {name: {"path": str(path.relative_to(PROJECT_ROOT)), "records_collected_this_run": 0} for name, (path, _) in DATASETS.items()},
        }
        exit_code = 2
    _write_status(status)
    print(json.dumps(status, indent=2, sort_keys=True))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
