"""Offline tests for the official Meta dataset collection boundary."""

from __future__ import annotations

import csv
import unittest
from pathlib import Path
from uuid import uuid4

from social_collection import meta_graph_collector as collector


class MetaDatasetCollectorTests(unittest.TestCase):
    def test_content_rows_are_unlabelled_and_retain_provenance(self):
        row = collector._content_row(
            "instagram", "ig-1",
            {
                "id": "media-1", "caption": "Review https://example.com/a",
                "timestamp": "2026-11-20T00:00:00+0000", "permalink": "https://instagram.com/p/example",
                "media_type": "IMAGE", "like_count": 7, "comments_count": 2,
            },
            "META-TEST", "2026-11-20T01:00:00+00:00",
        )
        self.assertEqual(row["platform"], "instagram")
        self.assertEqual(row["source_object_id"], "media-1")
        self.assertEqual(row["extracted_url_count"], 1)
        self.assertEqual(row["manual_label"], "")
        self.assertEqual(row["annotation_status"], "unlabelled")

    def test_url_rows_reuse_the_existing_lexical_feature_contract(self):
        account = {
            "platform": "facebook", "account_id": "page-1", "website": "https://example.org",
            "source_created_at": "", "source_url": "https://facebook.com/example",
        }
        rows = collector._url_rows(account, [], "META-TEST", "2026-11-20T01:00:00+00:00")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://example.org")
        self.assertEqual(rows[0]["manual_label"], "")
        self.assertTrue(all(feature in rows[0] for feature in collector.URL_FEATURES))

    def test_refresh_preserves_existing_manual_annotations(self):
        collector.DATASET_DIR.mkdir(parents=True, exist_ok=True)
        path = collector.DATASET_DIR / ("test_annotation_refresh_" + uuid4().hex + ".csv")
        try:
            fields = collector.ACCOUNT_FIELDS
            original = {
                "record_id": "same", "platform": "facebook", "manual_label": "reviewed_label",
                "label_evidence": "Case reference", "annotation_status": "approved",
                "annotation_reviewed_at": "2026-11-20T00:00:00+00:00",
            }
            collector._upsert_rows(path, fields, [original])
            refreshed = {"record_id": "same", "platform": "facebook", "account_name": "Updated Page", **collector._unlabelled_fields()}
            result = collector._upsert_rows(path, fields, [refreshed])
            self.assertEqual(result["updated"], 1)
            with path.open(newline="", encoding="utf-8") as handle:
                row = next(csv.DictReader(handle))
            self.assertEqual(row["manual_label"], "reviewed_label")
            self.assertEqual(row["annotation_status"], "approved")
            self.assertEqual(row["account_name"], "Updated Page")
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
