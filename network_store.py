"""SQLite persistence for authenticated network analyses.

Legacy JSON files are read once on startup and imported only when they contain
an owner id.  Files are never removed or rewritten by this module.
"""
import json
import os
import sqlite3
import hashlib
import hmac
import secrets
from datetime import datetime, timezone
from uuid import uuid4


class NetworkStore:
    def __init__(self, data_root, legacy_root=None):
        """Persist application data outside the source tree when configured.

        ``legacy_root`` remains separate so an existing local installation can
        import its historical JSON once while a production container writes
        only to its mounted data directory.
        """
        os.makedirs(data_root, mode=0o700, exist_ok=True)
        self.path = os.path.join(data_root, "network_defense.db")
        self.legacy_history = os.path.join(legacy_root or data_root, "results", "analysis_history.json")
        self._initialize()
        self._import_legacy_history()

    def _connection(self):
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def _initialize(self):
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("""CREATE TABLE IF NOT EXISTS network_analyses (
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL, source TEXT NOT NULL,
                created_at TEXT NOT NULL, input_json TEXT NOT NULL, result_json TEXT NOT NULL,
                prediction TEXT, confidence REAL, risk_score REAL, severity TEXT,
                category_available INTEGER NOT NULL DEFAULT 0, report_reference TEXT
            )""")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_network_user_time ON network_analyses(user_id, created_at DESC)")
            connection.execute("""CREATE TABLE IF NOT EXISTS collector_registrations (
                id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, name TEXT NOT NULL,
                token_digest TEXT NOT NULL, created_at TEXT NOT NULL,
                last_seen_at TEXT, last_event_at TEXT,
                desired_state TEXT NOT NULL DEFAULT 'stopped',
                runtime_state TEXT NOT NULL DEFAULT 'awaiting_agent',
                revoked_at TEXT
            )""")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_collectors_owner ON collector_registrations(owner_id, created_at DESC)")
            connection.execute("""CREATE TABLE IF NOT EXISTS collector_ingests (
                observation_id TEXT PRIMARY KEY, collector_id TEXT NOT NULL,
                analysis_id TEXT NOT NULL, created_at TEXT NOT NULL,
                FOREIGN KEY(collector_id) REFERENCES collector_registrations(id),
                FOREIGN KEY(analysis_id) REFERENCES network_analyses(id)
            )""")
            connection.execute("""CREATE TABLE IF NOT EXISTS network_analysis_reviews (
                analysis_id TEXT PRIMARY KEY, user_id TEXT NOT NULL,
                disposition TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                FOREIGN KEY(analysis_id) REFERENCES network_analyses(id)
            )""")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_network_reviews_user ON network_analysis_reviews(user_id, updated_at DESC)")
            # Existing installations predate managed start/stop state.  Keep
            # this migration additive so collectors and historical analyses
            # remain intact during upgrades.
            columns = {row[1] for row in connection.execute("PRAGMA table_info(collector_registrations)")}
            for column, definition in {
                "last_event_at": "TEXT",
                "desired_state": "TEXT NOT NULL DEFAULT 'stopped'",
                "runtime_state": "TEXT NOT NULL DEFAULT 'awaiting_agent'",
            }.items():
                if column not in columns:
                    connection.execute(f"ALTER TABLE collector_registrations ADD COLUMN {column} {definition}")

    def _import_legacy_history(self):
        if not os.path.isfile(self.legacy_history):
            return
        try:
            with open(self.legacy_history, encoding="utf-8") as handle:
                rows = json.load(handle)
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(rows, list):
            return
        with self._connection() as connection:
            for row in rows:
                owner = row.get("user_id")
                if not owner:
                    continue
                marker = row.get("analysis_id") or row.get("id")
                if marker and connection.execute("SELECT 1 FROM network_analyses WHERE id=?", (str(marker),)).fetchone():
                    continue
                # Older legacy rows had no stable ID. Deduplicate them by their
                # original owner, timestamp, and stored payload before import.
                if not marker and connection.execute(
                    "SELECT 1 FROM network_analyses WHERE user_id=? AND created_at=? AND result_json=?",
                    (owner, row.get("timestamp") or self._now(), json.dumps(row)),
                ).fetchone():
                    continue
                self._insert(connection, str(marker or uuid4()), owner, row.get("source", "legacy-json"), row.get("timestamp") or self._now(), row, row)

    @staticmethod
    def _now(): return datetime.now(timezone.utc).isoformat()

    def _insert(self, connection, analysis_id, user_id, source, timestamp, metadata, result):
        if not isinstance(result, dict):
            result = {"stored_result": result}
        detection = result.get("detection", {}) if isinstance(result, dict) else {}
        classification = result.get("classification", {}) if isinstance(result, dict) else {}
        risk = result.get("risk_assessment", {}) if isinstance(result, dict) else {}
        classification = classification if isinstance(classification, dict) else {}
        def stored_value(nested, key):
            value = nested.get(key) if isinstance(nested, dict) else None
            return value if value is not None else result.get(key)
        connection.execute("INSERT OR IGNORE INTO network_analyses VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (
            analysis_id, user_id, source, timestamp, json.dumps(metadata), json.dumps(result),
            stored_value(detection, "prediction"), stored_value(detection, "confidence"),
            stored_value(risk, "risk_score"), stored_value(risk, "severity"),
            int(classification.get("attack_type") not in (None, "Not available for manual input")), result.get("report_reference"),
        ))

    def save(self, user_id, source, metadata, result):
        analysis_id = str(uuid4())
        with self._connection() as connection:
            self._insert(connection, analysis_id, user_id, source, self._now(), metadata, result)
        return analysis_id

    @staticmethod
    def _token_digest(token):
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def create_collector(self, owner_id, name, desired_state="stopped"):
        """Create a collector credential; the bearer secret is returned once only."""
        if desired_state not in {"running", "stopped"}:
            raise ValueError("Unsupported collector initial state.")
        collector_id = "col_" + uuid4().hex
        token = "cdcol_" + secrets.token_urlsafe(32)
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO collector_registrations "
                "(id, owner_id, name, token_digest, created_at, desired_state, runtime_state) "
                "VALUES (?, ?, ?, ?, ?, ?, 'awaiting_agent')",
                (collector_id, owner_id, name, self._token_digest(token), self._now(), desired_state),
            )
        return collector_id, token

    def authenticate_collector(self, collector_id, token):
        """Return a collector's owner only for an active, matching credential."""
        with self._connection() as connection:
            row = connection.execute(
                "SELECT owner_id, token_digest FROM collector_registrations WHERE id=? AND revoked_at IS NULL",
                (collector_id,),
            ).fetchone()
        if not row or not token or not hmac.compare_digest(row["token_digest"], self._token_digest(token)):
            return None
        return row["owner_id"]

    def mark_collector_seen(self, collector_id):
        """Record a delivered flow as an actual capture event, not a simulation."""
        with self._connection() as connection:
            connection.execute(
                "UPDATE collector_registrations "
                "SET last_seen_at=?, last_event_at=?, runtime_state='capturing' "
                "WHERE id=? AND revoked_at IS NULL",
                (self._now(), self._now(), collector_id),
            )

    def collector_command(self, collector_id):
        """Return the server-authorized desired state for an active sensor."""
        with self._connection() as connection:
            row = connection.execute(
                "SELECT desired_state FROM collector_registrations WHERE id=? AND revoked_at IS NULL",
                (collector_id,),
            ).fetchone()
        return row["desired_state"] if row else None

    def record_collector_heartbeat(self, collector_id, runtime_state):
        if runtime_state not in {"starting", "capturing", "paused", "stopping", "error"}:
            raise ValueError("Unsupported collector runtime state.")
        with self._connection() as connection:
            connection.execute(
                "UPDATE collector_registrations SET last_seen_at=?, runtime_state=? "
                "WHERE id=? AND revoked_at IS NULL",
                (self._now(), runtime_state, collector_id),
            )

    def set_collector_state(self, collector_id, owner_id, desired_state):
        if desired_state not in {"running", "stopped"}:
            raise ValueError("Unsupported collector command.")
        with self._connection() as connection:
            updated = connection.execute(
                "UPDATE collector_registrations SET desired_state=? "
                "WHERE id=? AND owner_id=? AND revoked_at IS NULL",
                (desired_state, collector_id, owner_id),
            ).rowcount
        return bool(updated)

    def collectors_for_owner(self, owner_id):
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT id, name, created_at, last_seen_at, last_event_at, desired_state, runtime_state, revoked_at "
                "FROM collector_registrations WHERE owner_id=? ORDER BY created_at DESC",
                (owner_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def revoke_collector(self, collector_id, owner_id):
        with self._connection() as connection:
            updated = connection.execute(
                "UPDATE collector_registrations SET revoked_at=?, desired_state='stopped', runtime_state='revoked' "
                "WHERE id=? AND owner_id=? AND revoked_at IS NULL",
                (self._now(), collector_id, owner_id),
            ).rowcount
        return bool(updated)

    def collector_observation_exists(self, observation_id):
        with self._connection() as connection:
            return bool(connection.execute(
                "SELECT 1 FROM collector_ingests WHERE observation_id=?", (observation_id,)
            ).fetchone())

    def save_collector_observation(self, observation_id, collector_id, user_id, metadata, result):
        """Atomically persist one accepted live observation, deduplicating retries."""
        analysis_id = str(uuid4())
        with self._connection() as connection:
            if connection.execute(
                "SELECT 1 FROM collector_ingests WHERE observation_id=?", (observation_id,)
            ).fetchone():
                return None
            self._insert(connection, analysis_id, user_id, "live-collector", self._now(), metadata, result)
            connection.execute(
                "INSERT INTO collector_ingests VALUES (?, ?, ?, ?)",
                (observation_id, collector_id, analysis_id, self._now()),
            )
        return analysis_id

    def recent_collector_observations(self, owner_id, limit=20):
        with self._connection() as connection:
            rows = connection.execute(
                """SELECT analyses.*, reviews.disposition AS review_disposition,
                          reviews.notes AS review_notes, reviews.updated_at AS review_updated_at
                   FROM network_analyses AS analyses
                   LEFT JOIN network_analysis_reviews AS reviews ON reviews.analysis_id=analyses.id AND reviews.user_id=analyses.user_id
                   WHERE analyses.user_id=? AND analyses.source='live-collector'
                   ORDER BY analyses.created_at DESC LIMIT ?""",
                (owner_id, limit),
            ).fetchall()
        return [self._row(row) for row in rows]

    def save_network_review(self, analysis_id, user_id, disposition, notes):
        """Store owner-scoped human feedback; it never retrains a model automatically."""
        now = self._now()
        with self._connection() as connection:
            owned = connection.execute(
                "SELECT 1 FROM network_analyses WHERE id=? AND user_id=? AND source='live-collector'",
                (analysis_id, user_id),
            ).fetchone()
            if not owned:
                return None
            connection.execute(
                """INSERT INTO network_analysis_reviews (analysis_id, user_id, disposition, notes, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(analysis_id) DO UPDATE SET
                       disposition=excluded.disposition, notes=excluded.notes, updated_at=excluded.updated_at""",
                (analysis_id, user_id, disposition, notes, now, now),
            )
        return {"disposition": disposition, "notes": notes, "updated_at": now}

    def latest(self, user_id):
        with self._connection() as connection:
            row = connection.execute("SELECT * FROM network_analyses WHERE user_id=? ORDER BY created_at DESC LIMIT 1", (user_id,)).fetchone()
        return self._row(row) if row else None

    def history(self, user_id, limit=50, offset=0):
        with self._connection() as connection:
            rows = connection.execute("SELECT * FROM network_analyses WHERE user_id=? ORDER BY created_at DESC LIMIT ? OFFSET ?", (user_id, limit, offset)).fetchall()
        return [self._row(row) for row in rows]

    def healthy(self):
        """Run a minimal, read-only SQLite probe for readiness checks."""
        try:
            with self._connection() as connection:
                connection.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    def _row(self, row):
        result = json.loads(row["result_json"])
        metadata = json.loads(row["input_json"])
        if not isinstance(result, dict):
            result = {"stored_result": result}
        if not isinstance(metadata, dict):
            metadata = {}
        detection = result.get("detection", {}) if isinstance(result, dict) else {}
        classification = result.get("classification", {}) if isinstance(result, dict) else {}
        risk = result.get("risk_assessment", {}) if isinstance(result, dict) else {}
        firewall = result.get("firewall_action", {}) if isinstance(result, dict) else {}
        traffic = result.get("live_traffic", {}) if isinstance(result, dict) else {}
        detection = detection if isinstance(detection, dict) else {}
        classification = classification if isinstance(classification, dict) else {}
        risk = risk if isinstance(risk, dict) else {}
        firewall = firewall if isinstance(firewall, dict) else {}
        traffic = traffic if isinstance(traffic, dict) else {}
        # Normalize nested model output at the persistence boundary so the
        # dashboard, history, and statistics all consume the same real result.
        result.update({
            "analysis_id": row["id"], "user_id": row["user_id"], "timestamp": row["created_at"],
            "source": row["source"], "analysis_type": "NETWORK TRAFFIC",
            "prediction": detection.get("prediction", result.get("prediction")),
            "is_attack": detection.get("is_attack", result.get("is_attack")),
            "confidence": detection.get("confidence", result.get("confidence")),
            "attack_type": classification.get("attack_type", result.get("attack_type")),
            "risk_score": risk.get("risk_score", result.get("risk_score")),
            "severity": risk.get("severity", result.get("severity")),
            "firewall_action": firewall.get("action", result.get("firewall_action")),
        })
        row_keys = set(row.keys())
        if "review_disposition" in row_keys and row["review_disposition"]:
            result["review"] = {
                "disposition": row["review_disposition"],
                "notes": row["review_notes"],
                "updated_at": row["review_updated_at"],
            }
        for key in ("source_ip", "destination_ip", "protocol", "source_port", "destination_port"):
            if key in traffic:
                result[key] = traffic[key]
            elif key in metadata:
                result[key] = metadata[key]
        return result
