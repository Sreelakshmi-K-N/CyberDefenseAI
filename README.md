# CyberDefenseAI

CyberDefenseAI is an authenticated security-review application for manual network-risk assessments, header-only live-flow collection, and evidence-backed social-media risk assessments. It stores each signed-in user's records separately and can generate social-analysis reports.

It is intentionally honest about its scope: its collector does not store packet contents, alter firewall rules, or perform inline blocking. Social assessment always begins with deterministic evidence rules; its URL ML layer is used only after the explicit training workflow creates a validated model bundle.

## Run locally

1. Create and activate a Python 3.10 virtual environment.
2. Install the locked dependencies: `pip install -r requirements.txt`.
3. Copy `.env.example` to `.env` and set a unique `CYBERDEFENSE_SECRET_KEY`.
4. Configure SMTP before registering an account; verified-email signup and password reset require it.
5. Start the development server with `python app.py`, then open `http://127.0.0.1:5000`.

If no local secret is configured, development creates an untracked, user-readable-only session key in the configured data directory so ordinary local restarts do not invalidate sessions. Always set `CYBERDEFENSE_SECRET_KEY` explicitly before deployment; production refuses to start without it.

## Production deployment

Production startup fails closed unless all of the following are configured:

- `CYBERDEFENSE_ENV=production`
- a unique `CYBERDEFENSE_SECRET_KEY` of at least 32 characters
- `CYBERDEFENSE_ALLOWED_HOSTS`, containing the public hostname(s), comma-separated
- `CYBERDEFENSE_DATA_DIR`, a durable, writable directory outside the application image
- `REDIS_URL`, for shared rate limiting
- SMTP server, username, password, and default sender values

Terminate TLS at a controlled reverse proxy, set `CYBERDEFENSE_TRUST_PROXY=true`, and allow traffic to the application port only from that proxy. Set `CYBERDEFENSE_FORCE_HTTPS=true`; it is enabled automatically in production. Do not expose Redis publicly.

The included Docker Compose setup runs the web service locally on `127.0.0.1:8080` and keeps Redis on the private Compose network. It includes the trained model artifacts required for analysis. The application container is non-root, read-only apart from its durable data volume and temporary directory, and drops Linux capabilities. Populate the production environment values in `.env` first, then run `docker compose up --build -d`. Put a TLS reverse proxy in front of port 8080. Data is kept in the named `cyberdefense-data` volume.

For a non-container deployment, run the WSGI entry point behind the same TLS reverse proxy, for example:

`waitress-serve --listen=127.0.0.1:8080 --threads=8 app:app`

Use `/healthz` for liveness and `/readyz` for readiness probes. They are intentionally unauthenticated so the orchestrator can reach them; all user and operational APIs remain authenticated.

## Live flow collector

The live collector is deliberately a separate process. The web application does not silently begin packet capture when a user opens the dashboard. Run it only on a host or sensor where you have permission to observe traffic.

Each signed-in user can create and operate a collector of their own. The enrollment credential, controls, and observations are isolated to the account that created it.

1. Sign in and open **Live Flow Collector**.
2. Give the computer a name and select **Enable live telemetry**. Its private setup file downloads automatically; it contains a one-time credential, so keep it private and never commit it.
3. On the permitted Windows sensor, install the project dependencies and [Npcap](https://npcap.com/) once. From this project folder, double-click `start_live_collector.cmd` and approve Windows’ administrator prompt for packet capture.
4. The launcher automatically uses the newest CyberDefenseAI setup file in Downloads and the computer's normal network connection. It starts only after this explicit dashboard authorization and Windows permission; no interface selection, token copy/paste, or separate dashboard start action is required.
5. Use **Stop capture** in the dashboard whenever monitoring should end. It takes effect at the collector's next five-second heartbeat and prevents in-flight summaries from being saved server-side immediately.

For an advanced deployment on a different sensor or operating system, run
`python live_collector.py --config <private-setup-file>` from the project
folder. An administrator may also provide an explicit interface where needed.

The collector observes only IP addresses, protocol, ports, packet counts, byte counts, and flow duration. It keeps active flows and a small upload queue in bounded memory; it does not write PCAP files, inspect packet payloads, make firewall changes, or run inside the web container. A flow is uploaded when it closes, becomes idle, or reaches the configured interval. Oversized flows are emitted as consecutive real segments so they remain within the API limit. The dashboard refreshes every five seconds and marks an agent disconnected after 15 seconds without a heartbeat. The agent retries temporary dashboard outages with bounded backoff, then pauses capture after one minute without a control-channel response; it resumes only after a healthy authenticated heartbeat re-authorizes it. No undelivered packet data is written to disk. The dashboard can revoke a credential immediately.

Each live summary receives a separately trained header-only binary screen. It uses exactly the compatible collector fields: protocol, bytes and packets in both directions, and duration. Its derived features use totals, mean packet size, packet rate, and absolute directional imbalance, so it does not assume that the first observed endpoint initiated the connection. It is **not** a valid 42-feature or 194-feature UNSW-NB15 record, so no attack-category or payload/explanation claim is made for these observations. A live `Attack` is displayed as **Potential attack — review**, never as a confirmed intrusion. Owners can mark it as a correct detection, false positive, or unsure; feedback is stored separately and never retrains a model automatically.

## Security and operations

- Secure, HTTP-only, same-site session cookies; secure cookies and HSTS in production.
- CSRF validation for all state-changing authenticated requests.
- Strict host allow-list, HTTPS enforcement, request IDs, structured completion logs, restrictive security headers, and a self-hosted strict content-security policy.
- Redis-backed production rate limits and login throttling: five failed logins lock an identifier for 15 minutes. The same generic error is used for invalid credentials and a lock to limit account discovery.
- Social-review feedback is user-scoped, CSRF-protected, rate-limited, and never retrains a model automatically. Feedback requires offline review before an approved retraining run.
- URL model bundles are SHA-256 verified before deserialisation. Production additionally requires an HMAC-signed manifest using `SOCIAL_MODEL_INTEGRITY_KEY`, which must be injected as a deployment secret and never committed.
- Account passwords and one-time codes are hashed. OTP attempts are bounded. SMTP configuration and secrets are never returned by APIs or written to application logs.
- User-owned network analyses, social analyses, reports, and report downloads are filtered by the authenticated account.
- SQLite is suitable for this single-service deployment. Back up the configured data directory and run it on durable storage. It is not a replacement for a managed multi-region data service.
- `.env.example` contains placeholders only. Use a provider-specific SMTP credential (for Gmail, an App Password), keep `.env` out of version control, and rotate any credential that has ever been exposed.
- The application does not implicitly persist model predictions to the legacy JSON dashboard, feedback CSV, or network incident-report files. Those legacy paths are opt-in only for controlled offline use.

## Current capability boundaries

| Capability | Status |
| --- | --- |
| Manual network binary assessment | Available; validates four fields and uses the dedicated manual-input model. |
| Header-only live flow collector | Available to signed-in users with their own enrollment; opt-in sensor process, authenticated upload, bounded memory, and no payload retention. Uses its dedicated six-field header-only binary model and human-review feedback. |
| Full-flow assessment API | Preferred: exact raw 42-feature UNSW-NB15 flow schema, transformed by the saved full-flow pipeline. The former exact 194-feature numeric schema remains supported for compatibility. A live collector does not manufacture either record. |
| Social-media risk assessment | Evidence rules for submitted, authorised indicators. A calibrated Random Forest/XGBoost URL hybrid is available only when its validated local bundle is present; human review is required. |
| Latest result | Shows the signed-in user's latest saved network result; it is not live telemetry. |
| Firewall integration | Simulation and recommendation only; no firewall state is changed. |
| Email alerts and reports | A verified user receives an alert at their registered email address only for High-risk network or social assessments, when SMTP is configured. |

## Model Context Protocol (MCP)

Both analysis modules expose genuine MCP tool servers, built on the official
MCP Python SDK using the standard local `stdio` transport:

- Network traffic: `python -m mcp_servers.network_analysis_server`
- Social media defence: `python -m mcp_servers.social_defense_server`

They are separate, read-only integration boundaries for MCP-capable hosts. The
servers expose `tools/list` and `tools/call` through the protocol; they do not
pretend that ordinary Python agent calls are MCP. See
[`mcp_servers/README.md`](mcp_servers/README.md) for tool scopes and safety
boundaries. The dashboard workflows remain unchanged.

## Validation

### Full-flow network binary model

The full-flow binary detector is trained explicitly, never during application
startup:

`python -m models.train_full_flow_binary_detector`

It uses the supplied `dataset/UNSW_NB15_training-set.csv` only for fitting and
for a fixed stratified validation partition. The official
`dataset/UNSW_NB15_testing-set.csv` is not used to choose a model. The trainer
compares a Random Forest and XGBoost candidate, then serialises the selected
pipeline—training-median numeric imputation, categorical one-hot encoding,
feature order, and binary classifier—to
`models/saved/full_flow_binary_detector.joblib`. Its accompanying metadata at
`models/saved/full_flow_binary_detector_metadata.json` records the exact raw
and transformed feature schemas, `0=Normal`/`1=Attack` class mapping,
validation metrics, and official-test metrics for both candidates. Review the
recorded false-positive rate and confusion matrix before using the result in a
security decision.

The selected model's Attack decision threshold is also selected from the
training-only validation probabilities by maximising balanced accuracy (with
lower false-positive rate as the tie-breaker); it is not tuned on the official
test file. The saved metadata records that threshold and the resulting
validation and official-test metrics.

This model accepts a complete 42-field raw UNSW-NB15-compatible flow only. The
manual form and the header-only live collector must not be interpreted as
equivalent full-flow assessment paths.

### Header-only live-flow binary model

The live collector is trained and evaluated separately from the complete-flow
model:

`python -m models.train_live_flow_binary_detector`

It derives its input only from the six fields shared by the collector and the
provided UNSW-NB15 files: `protocol`, source/reply bytes, source/reply packet
counts, and duration. The trainer uses a fixed stratified validation split from
`dataset/UNSW_NB15_training-set.csv` to select between Random Forest and
XGBoost and to select a balanced-accuracy decision threshold. It leaves
`dataset/UNSW_NB15_testing-set.csv` untouched until final evaluation.

The currently saved XGBoost pipeline uses a validation-selected Attack
probability threshold of **0.693755328655**. On the untouched UNSW-NB15 test
file it measured: accuracy **0.908262**, precision **0.900345**, recall
**0.937108**, F1 **0.918359**, and false-positive rate **0.127081**
(confusion matrix `[[32298, 4702], [2851, 42481]]`). These are dataset results,
not a claim of performance on an unlabelled local network. The pipeline and
metadata are written to `models/saved/live_flow_binary_detector.joblib` and
`models/saved/live_flow_binary_detector_metadata.json`; deploy both reviewed
artifacts with the application.

### Social URL model training and evaluation

The supplied `dataset/url_features_extracted1.csv` contains URL features and a `ClassLabel` target. Train the social URL bundle explicitly; application startup never trains a model:

`python models/train_social_url_models.py`

The trainer uses domain-grouped train/validation/test partitions, selects an F1-optimal hybrid threshold only after enforcing the requested minimum validation precision (default 98%), and writes held-out Random Forest, XGBoost, hybrid metrics, and a training-only feature-drift baseline to `models/social_url/metadata.json`. Those figures describe only the supplied labelled dataset and its held-out URL-domain groups. Do not generalise them to social accounts, job offers, impersonation, or live platform data.

For production, supply a 32+ character `SOCIAL_MODEL_INTEGRITY_KEY` through the deployment secret store before training. The training command writes `integrity.json`, containing SHA-256 checksums plus an HMAC signature. Deploy the model bundle and the key through separate trusted paths; the application refuses to deserialize an unsigned or mismatched bundle in production. Review the generated held-out metrics and the minimum-precision policy before copying the bundle into a release.

### Social-investigation agent flow

The production social route uses specialist agents with a single orchestrator, not the older demonstration pipeline in `agents/social_media_agents.py`:

| Agent role | Production component | Authority |
| --- | --- | --- |
| Evidence agents | `SocialThreatIntelligenceEngine` and its fake-account, phishing, scam, job-fraud, spam, cyber, malware, URL, content-safety, and impersonation detectors | Produce cited deterministic indicators only. |
| URL-intelligence agent | `URLModelService` | Runs the validated Random Forest/XGBoost URL classifier only after bundle integrity validation; returns lexical model-input explanations. |
| Reputation agent | `URLReputationTool` | Uses local evidence by default. A live provider requires deployment enablement **and** per-assessment reviewer consent. |
| Correlation agent | Authorised submission correlation callback | Links only the same signed-in user's previously submitted handles; never scrapes social platforms. |
| Decision agent | `SocialDecisionAgent` | Combines independent evidence families without double-counting URL rules. It can require human review but cannot block or enforce. |
| Explanation agent | `EvidenceBoundLLMInvestigator` | Optional and evidence-bound. It has no enforcement authority and is not configured by default. |
| Reporting and feedback | authenticated Flask routes | Stores user-owned evidence, reports, reviewer outcomes, and numeric-only model telemetry. |

Rules use Unicode normalisation, word boundaries, common leetspeak normalisation, limited Hindi indicators, mixed-script/brand-like hostname evidence, and a protective-context reduction for clearly educational or preventative text. These signals remain review evidence, not proof of intent.

### Feedback and model monitoring

After a saved analysis, the owner may label it `true_positive`, `false_positive`, or `uncertain` and add a short note. Feedback remains separate from training data; an administrator must review, curate, and approve it before a later offline retraining run.

Administrators can query `GET /api/admin/social/model-health?days=30` for aggregate model versions, prediction distribution, reviewer labels, numeric feature drift, and model-integrity status. Runtime telemetry stores only hashed URLs plus numeric lexical features—never submitted post text or the raw URL. Drift warnings are operational prompts to investigate/revalidate; they do not retrain, change thresholds, or block content automatically.

The social investigation workflow stores evidence IDs, model and rule versions, tool mode, model-input explanations, decision-policy components, and cautious same-user cross-platform candidate links in its reports. It does not scrape Instagram, X, LinkedIn, or Facebook. Platform/API and LLM integration require separately approved credentials and configuration; the UI and reports display unavailable status instead of implying a live query occurred. `SOCIAL_ALLOW_EXTERNAL_REPUTATION=false` is the default. Even when deployment enables it, an approved reputation adapter is contacted only for a URL that the reviewer explicitly opts in to submit.

## Official Meta dataset collection

`social_collection.meta_graph_collector` is an offline, opt-in curation tool
for building four unlabelled social-security datasets from data that the
deployment is authorised to read with the official Meta Graph API. It is not
part of the dashboard request path and does not change the manual social-risk
assessment workflow.

Before collection, set `META_GRAPH_ACCESS_TOKEN` in the uncommitted `.env`
file. The collector checks `GET /me/permissions` before discovering accounts.
It requires `pages_show_list`, `pages_read_engagement`, and
`pages_read_user_content` for Facebook Page collection; it additionally requires `instagram_basic` for Page-linked
Instagram professional-account collection. It reads only Page/professional
account profiles and their owned posts/media; it does not read private
messages, comments, personal Instagram accounts, personal Facebook profiles,
or arbitrary public accounts.

Run the permission check before granting collection access:

```text
python -m social_collection.meta_graph_collector --check
```

After reviewing its output and the discovered scope, collect at most 100 owned
posts/media per account:

```text
python -m social_collection.meta_graph_collector --collect --limit 100
```

The collector writes header-only CSVs on first run, then stores authorised
records under `dataset/social_media/`. It creates account, content, behaviour,
and URL-feature datasets. It removes duplicates by deterministic record ID,
preserves manual annotation columns across refreshes, and keeps every fetched
record unlabelled. The file `collection_status.json` reports configuration,
permission, and collection status without ever storing or printing tokens.
See [`dataset/social_media/README.md`](dataset/social_media/README.md) for
schemas, permitted scope, and manual-labelling rules.

Run the focused regression suite with:

`python -m unittest discover -s tests -v`

The suite covers authentication barriers, CSRF, the manual-form-to-model-to-SQLite workflow, administrator-only operational APIs, user-owned live-collector enrollment, start/stop commands, ingestion, replay protection, account isolation and revocation, input validation, strict browser headers, production probes, correct 404 behavior, and the declared feature boundaries.
