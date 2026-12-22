# Authorised Meta Graph API Social-Media Datasets

This directory is populated only by
`python -m social_collection.meta_graph_collector --collect`. The collector
uses the official Meta Graph API and never uses scraping. Until a Meta access
token with the necessary permissions is configured, each CSV contains its
schema header only and is **not** a synthetic dataset.

## Scope and safeguards

- Facebook data is limited to Pages authorised for the configured Meta user.
- Instagram data is limited to professional accounts linked to those Pages.
- The collector reads account/profile metadata plus owned Page posts or owned
  Instagram media metadata. It does not collect private messages, comments,
  personal Facebook profiles, personal Instagram accounts, or arbitrary public
  accounts.
- API access tokens are read only from the environment. They are never saved
  in CSV, JSON status reports, source code, or logs.
- API content and account metadata are not proof that an account is fake or
  that content is malicious. The collector never infers a label.

## Files

| File | Purpose | Key source fields | Label policy |
| --- | --- | --- | --- |
| `fake_suspicious_accounts_unlabelled.csv` | Candidate account-profile records for later fake/suspicious-account research. | `platform`, IDs, profile text, category, follower/following/media counts, source/collection timestamps. | `manual_label` is empty; evidence must be supplied by a reviewer. |
| `malicious_content_unlabelled.csv` | Owned Page post and Instagram media records for content annotation. | Content text, type, engagement counts, URL count, created/collection timestamps. | No phishing/scam/spam/harassment label is assigned automatically. |
| `suspicious_behaviour_unlabelled.csv` | Daily per-account snapshots derived from collected owned content. | Item counts, observed time window, aggregate/median engagement, URL-bearing content count. | Values are descriptive, not anomaly labels. |
| `phishing_urls_unlabelled.csv` | HTTP(S) URLs extracted from the collected text or authorised account website fields. | Source provenance plus the existing `social-url-lexical-v1` feature contract. | URLs are unlabelled; URL features are not a phishing verdict. |
| `collection_status.json` | Latest safe run status, permissions, and record totals. | No tokens or raw response bodies. | N/A |

Every CSV records `platform` (`facebook` or `instagram`), `data_source`, a
source object ID/type, `source_created_at` when available, and
`collection_timestamp`. Missing permitted API fields are retained as blank
cells and named in `missing_fields`; numeric zeros are not treated as missing.

## Manual labelling

The following columns are retained during collection refreshes and are the
only place where a curated label may be entered:

- `manual_label`: approved class from the project’s annotation guide.
- `label_evidence`: reviewer reference explaining the verified evidence.
- `annotation_status`: starts as `unlabelled`; update only after review.
- `annotation_reviewed_at`: UTC timestamp of the manual decision.

Keep the unlabelled files separate from any training-ready curated export.
Do not train an account, behaviour, content, or URL model from these records
until the labels, consent basis, quality checks, and class definitions have
been reviewed and documented.

## Schema notes

The URL dataset reuses the current project's `URL_FEATURES` order from
`agents/social_intelligence/url_features.py`: `url_length`, `has_ip_address`,
`dot_count`, `https_flag`, `url_entropy`, `token_count`, `subdomain_count`,
`query_param_count`, `tld_length`, `path_length`, `has_hyphen_in_domain`,
`number_of_digits`, `tld_popularity`, `suspicious_file_extension`,
`domain_name_length`, and `percentage_numeric_chars`.

No `ClassLabel` is generated for this dataset. A future reviewed export may
map validated manual labels to a model-specific target only after its curation
criteria have been agreed.
