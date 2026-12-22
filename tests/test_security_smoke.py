"""Focused route smoke checks for the hardened Flask APIs."""

import unittest
import json
from tempfile import TemporaryDirectory
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import app as application
from live_collector import FlowAggregator, MAX_OBSERVATION_BYTES, apply_setup_file, load_setup_file
from network_store import NetworkStore
from social_defense import _connection, _login_is_locked, _record_failed_login, initialize_database


class SecuritySmokeTests(unittest.TestCase):
    def setUp(self):
        application.app.config.update(TESTING=True)
        self.client = application.app.test_client()

    def _login_session(self):
        with self.client.session_transaction() as session:
            session["user_id"] = "smoke-test-user"
            session["csrf_token"] = "smoke-test-csrf-token"

    def test_sensitive_status_requires_login(self):
        self.assertEqual(self.client.get("/api/status").status_code, 401)
        self.assertEqual(self.client.get("/api/history").status_code, 401)

    def test_manual_analysis_requires_csrf_after_login(self):
        self._login_session()
        response = self.client.post("/api/manual-analysis", json={})
        self.assertEqual(response.status_code, 403)

    def test_social_assessment_requires_csrf_after_login(self):
        self._login_session()
        response = self.client.post("/api/social/threat-intelligence", json={})
        self.assertEqual(response.status_code, 403)

    def test_manual_analysis_validates_ips(self):
        self._login_session()
        token = self.client.get("/api/csrf-token").get_json()["csrf_token"]
        response = self.client.post(
            "/api/manual-analysis",
            json={"source_ip": "not-an-ip", "destination_ip": "8.8.8.8", "packet_size": 512, "protocol": "tcp"},
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(response.status_code, 400)

    def test_status_and_ui_are_honest_about_demo_features(self):
        self._login_session()
        payload = self.client.get("/api/status").get_json()
        self.assertEqual(payload["components"]["live_monitor"], "Available with the dedicated header-only binary model")
        self.assertIn(payload["components"]["social_assessment"], {"Rule-based prototype", "Validated hybrid URL assessment"})
        self.assertEqual(payload["components"]["firewall_enforcement"], "Recommendation-only response")
        page = self.client.get("/network/live").get_data(as_text=True)
        self.assertIn("header-only flow summaries", page)
        self.assertIn('src="/static/js/network_live.js?v=', page)
        social = self.client.get("/social/manual").get_data(as_text=True)
        self.assertIn("A phishing-URL model is used only when a validated local model bundle is available", social)

    def test_social_status_reports_actual_model_availability(self):
        self._login_session()
        dashboard = self.client.get("/").get_data(as_text=True)
        self.assertIn('src="/static/js/overview.js?v=', dashboard)
        payload = self.client.get("/api/social/status").get_json()
        self.assertIn(payload["status"], {"Rule-based prototype", "Validated hybrid URL assessment"})
        self.assertIsInstance(payload["model"], dict)
        self.assertIn("available", payload["model"])

    def test_full_flow_contract_and_user_monitor_are_honest(self):
        self._login_session()
        token = self.client.get("/api/csrf-token").get_json()["csrf_token"]
        response = self.client.post("/api/network/full-flow-analysis", json={"features": {}}, headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["feature_count"], 194)
        self.assertEqual(self.client.get("/api/monitor/status").status_code, 200)
        self.assertIn(self.client.get("/api/social/rules").get_json()["assessment_type"], {"rule-based", "validated-hybrid"})

    def test_security_headers_are_present(self):
        response = self.client.get("/login")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])

    def test_csp_is_strict_and_frontend_code_is_self_hosted(self):
        self._login_session()
        response = self.client.get("/network/manual")
        body = response.get_data(as_text=True)
        policy = response.headers["Content-Security-Policy"]
        self.assertIn("script-src 'self'", policy)
        self.assertNotIn("unsafe-inline", policy)
        self.assertNotIn("https://", body)
        self.assertIn('src="/static/js/network_manual.js?v=', body)
        self.assertIn('src="/static/js/app_shell.js?v=', body)

    def test_administrator_endpoints_require_administrator_role(self):
        self._login_session()
        self.assertEqual(self.client.get("/api/network/model-metadata").status_code, 403)
        self.assertEqual(self.client.get("/api/admin/users").status_code, 403)
        self.assertEqual(self.client.get("/api/admin/audit-log").status_code, 403)

    def test_unknown_route_stays_a_404(self):
        self.assertEqual(self.client.get("/not-a-real-route").status_code, 404)

    def test_orchestrator_probes_are_available_without_a_user_session(self):
        self.assertEqual(self.client.get("/healthz").status_code, 200)
        self.assertIn(self.client.get("/readyz").status_code, (200, 503))

    def test_development_session_secret_survives_a_local_restart(self):
        with TemporaryDirectory() as temporary_data_dir:
            with patch.object(application, "DATA_DIR", temporary_data_dir), patch.object(application, "configured_secret", ""), patch.object(application, "DEPLOYMENT_ENV", "development"):
                first_secret = application._session_signing_secret()
                second_secret = application._session_signing_secret()
            self.assertGreaterEqual(len(first_secret), 32)
            self.assertEqual(first_secret, second_secret)

    def test_login_lockout_state_is_persisted_without_disclosing_an_account(self):
        original_data_dir = application.app.config["DATA_DIR"]
        with TemporaryDirectory() as temporary_data_dir:
            application.app.config["DATA_DIR"] = temporary_data_dir
            try:
                with application.app.app_context():
                    initialize_database()
                    connection = _connection()
                    try:
                        for _ in range(5):
                            _record_failed_login(connection, "unknown@example.test")
                        self.assertTrue(_login_is_locked(connection, "unknown@example.test"))
                    finally:
                        connection.close()
            finally:
                application.app.config["DATA_DIR"] = original_data_dir


class LiveCollectorTests(unittest.TestCase):
    """Exercise the collector contract without attempting any packet capture."""

    def setUp(self):
        self.temp_data = TemporaryDirectory()
        self.original_data_dir = application.app.config["DATA_DIR"]
        self.original_network_store = application.network_store
        application.app.config.update(TESTING=True, DATA_DIR=self.temp_data.name)
        application.network_store = NetworkStore(self.temp_data.name)
        with application.app.app_context():
            initialize_database()
            with _connection() as connection:
                connection.execute(
                    "INSERT INTO social_users VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    ("collector-user", "Collector User", "collector-user@example.test", None, 1, None, None, "2026-01-01T00:00:00+00:00", "user"),
                )
                connection.execute(
                    "INSERT INTO social_users VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    ("collector-other-user", "Other User", "collector-other@example.test", None, 1, None, None, "2026-01-01T00:00:00+00:00", "user"),
                )
        self.client = application.app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = "collector-user"
            session["csrf_token"] = "collector-test-csrf"

    def tearDown(self):
        application.network_store = self.original_network_store
        application.app.config["DATA_DIR"] = self.original_data_dir
        self.temp_data.cleanup()

    @staticmethod
    def _observation(observation_id):
        return {
            "observation_id": str(observation_id),
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.25",
            "source_port": 51000,
            "destination_port": 443,
            "protocol": "tcp",
            "source_bytes": 512,
            "destination_bytes": 128,
            "source_packets": 2,
            "destination_packets": 1,
            "duration_ms": 125,
        }

    def test_collector_enrollment_ingestion_replay_and_revocation(self):
        csrf_headers = {"X-CSRF-Token": "collector-test-csrf"}
        enrollment = self.client.post(
            "/api/monitor/enrollment", json={"name": "Test sensor"}, headers=csrf_headers,
        )
        self.assertEqual(enrollment.status_code, 201)
        credential = enrollment.get_json()
        self.assertTrue(credential["collector_id"].startswith("col_"))
        self.assertTrue(credential["token"].startswith("cdcol_"))

        headers = {
            "Authorization": "Bearer " + credential["token"],
            "X-Collector-ID": credential["collector_id"],
        }
        observation = self._observation(uuid4())
        # The server refuses events until the collector owner explicitly
        # requests capture and the connected agent confirms that state.
        stopped = self.client.post("/api/collector/v1/observations", json=observation, headers=headers)
        self.assertEqual(stopped.status_code, 202)
        self.assertFalse(stopped.get_json()["accepted"])

        command = self.client.post(
            "/api/monitor/collector-state",
            json={"collector_id": credential["collector_id"], "command": "start"},
            headers=csrf_headers,
        )
        self.assertEqual(command.status_code, 200)
        starting = self.client.get("/api/collector/v1/control?state=starting", headers=headers)
        self.assertEqual(starting.status_code, 200)
        self.assertEqual(starting.get_json()["desired_state"], "running")
        capturing = self.client.get("/api/collector/v1/control?state=capturing", headers=headers)
        self.assertEqual(capturing.status_code, 200)

        first = self.client.post("/api/collector/v1/observations", json=observation, headers=headers)
        self.assertEqual(first.status_code, 201)
        replay = self.client.post("/api/collector/v1/observations", json=observation, headers=headers)
        self.assertEqual(replay.status_code, 200)
        self.assertTrue(replay.get_json()["duplicate"])

        status = self.client.get("/api/monitor/status")
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.get_json()["state"], "active")
        self.assertEqual(len(status.get_json()["recent_observations"]), 1)
        stored_event = status.get_json()["recent_observations"][0]
        self.assertEqual(stored_event["source"], "live-collector")
        self.assertEqual(stored_event["source_ip"], "192.0.2.10")
        self.assertEqual(stored_event["protocol"], "tcp")

        stop_command = self.client.post(
            "/api/monitor/collector-state",
            json={"collector_id": credential["collector_id"], "command": "stop"},
            headers=csrf_headers,
        )
        self.assertEqual(stop_command.status_code, 200)
        discarded = self.client.post("/api/collector/v1/observations", json=self._observation(uuid4()), headers=headers)
        self.assertEqual(discarded.status_code, 202)
        paused = self.client.get("/api/collector/v1/control?state=paused", headers=headers)
        self.assertEqual(paused.get_json()["desired_state"], "stopped")

        revoked = self.client.post(
            "/api/monitor/revoke", json={"collector_id": credential["collector_id"]}, headers=csrf_headers,
        )
        self.assertEqual(revoked.status_code, 200)
        blocked = self.client.post(
            "/api/collector/v1/observations", json=self._observation(uuid4()), headers=headers,
        )
        self.assertEqual(blocked.status_code, 401)

    def test_users_can_operate_only_their_own_collectors_and_events(self):
        owner_headers = {"X-CSRF-Token": "collector-test-csrf"}
        enrollment = self.client.post(
            "/api/monitor/enrollment", json={"name": "Private sensor"}, headers=owner_headers,
        )
        self.assertEqual(enrollment.status_code, 201)
        credential = enrollment.get_json()
        collector_headers = {
            "Authorization": "Bearer " + credential["token"],
            "X-Collector-ID": credential["collector_id"],
        }
        self.assertEqual(self.client.post(
            "/api/monitor/collector-state",
            json={"collector_id": credential["collector_id"], "command": "start"},
            headers=owner_headers,
        ).status_code, 200)
        self.assertEqual(self.client.get("/api/collector/v1/control?state=capturing", headers=collector_headers).status_code, 200)
        self.assertEqual(self.client.post(
            "/api/collector/v1/observations", json=self._observation(uuid4()), headers=collector_headers,
        ).status_code, 201)

        other_client = application.app.test_client()
        with other_client.session_transaction() as session:
            session["user_id"] = "collector-other-user"
            session["csrf_token"] = "other-collector-csrf"
        other_headers = {"X-CSRF-Token": "other-collector-csrf"}

        other_status = other_client.get("/api/monitor/status")
        self.assertEqual(other_status.status_code, 200)
        self.assertEqual(other_status.get_json()["collectors"], [])
        self.assertEqual(other_status.get_json()["recent_observations"], [])
        self.assertEqual(other_client.post(
            "/api/monitor/collector-state",
            json={"collector_id": credential["collector_id"], "command": "stop"},
            headers=other_headers,
        ).status_code, 404)
        self.assertEqual(other_client.post(
            "/api/monitor/revoke", json={"collector_id": credential["collector_id"]}, headers=other_headers,
        ).status_code, 404)

    def test_flow_aggregation_keeps_only_bounded_header_summary(self):
        aggregator = FlowAggregator(flush_seconds=10, timeout_seconds=2, max_flows=100)
        forward = {
            "source_ip": "192.0.2.10", "destination_ip": "198.51.100.25",
            "source_port": 51000, "destination_port": 443, "protocol": "tcp",
            "packet_bytes": 500, "closed": False,
        }
        reverse = {
            "source_ip": "198.51.100.25", "destination_ip": "192.0.2.10",
            "source_port": 443, "destination_port": 51000, "protocol": "tcp",
            "packet_bytes": 120, "closed": False,
        }
        self.assertEqual(aggregator.record(forward, now=0), [])
        self.assertEqual(aggregator.record(reverse, now=0.5), [])
        summaries = aggregator.expire(now=2.5)
        self.assertEqual(len(summaries), 1)
        summary = summaries[0]
        self.assertEqual(summary["source_bytes"], 500)
        self.assertEqual(summary["destination_bytes"], 120)
        self.assertEqual(summary["duration_ms"], 2500)
        self.assertEqual(set(summary), {
            "observation_id", "source_ip", "destination_ip", "source_port", "destination_port", "protocol",
            "source_bytes", "destination_bytes", "source_packets", "destination_packets", "duration_ms",
        })

    def test_live_event_uses_the_collector_compatible_model_and_stores_its_actual_output(self):
        csrf_headers = {"X-CSRF-Token": "collector-test-csrf"}
        enrollment = self.client.post(
            "/api/monitor/enrollment", json={"name": "Model contract sensor", "start_capture": True}, headers=csrf_headers,
        )
        credential = enrollment.get_json()
        collector_headers = {
            "Authorization": "Bearer " + credential["token"],
            "X-Collector-ID": credential["collector_id"],
        }
        self.assertEqual(self.client.get("/api/collector/v1/control?state=capturing", headers=collector_headers).status_code, 200)
        observation = self._observation(uuid4())
        expected = application.cyber_system.detection_agent.detect_live_flow(observation)
        accepted = self.client.post("/api/collector/v1/observations", json=observation, headers=collector_headers)
        self.assertEqual(accepted.status_code, 201)

        saved = self.client.get("/api/monitor/status").get_json()["recent_observations"][0]
        detection = saved["detection"]
        self.assertEqual(detection["input_schema"], "live-header-flow-v1")
        self.assertEqual(detection["prediction"], expected["prediction"])
        self.assertEqual(detection["attack_probability"], expected["attack_probability"])
        self.assertEqual(detection["confidence"], expected["confidence"])
        self.assertEqual(detection["feature_summary"]["total_bytes"], 640)
        self.assertIn("bidirectional byte/packet counters", saved["live_traffic"]["assessment_scope"])
        self.assertEqual(saved["classification"]["attack_type"], "Not available for header-only live flow")
        self.assertEqual(saved["risk_assessment"]["severity"], "Not available")

    def test_live_review_is_owner_scoped_and_does_not_change_the_saved_prediction(self):
        csrf_headers = {"X-CSRF-Token": "collector-test-csrf"}
        credential = self.client.post(
            "/api/monitor/enrollment", json={"name": "Review sensor", "start_capture": True}, headers=csrf_headers,
        ).get_json()
        collector_headers = {
            "Authorization": "Bearer " + credential["token"],
            "X-Collector-ID": credential["collector_id"],
        }
        self.client.get("/api/collector/v1/control?state=capturing", headers=collector_headers)
        observation = self._observation(uuid4())
        accepted = self.client.post("/api/collector/v1/observations", json=observation, headers=collector_headers)
        self.assertEqual(accepted.status_code, 201)
        analysis_id = accepted.get_json()["analysis_id"]
        before = self.client.get("/api/monitor/status").get_json()["recent_observations"][0]["detection"]["prediction"]

        review = self.client.post(
            f"/api/network/analyses/{analysis_id}/review",
            json={"disposition": "false_positive", "notes": "Authorised test connection."},
            headers=csrf_headers,
        )
        self.assertEqual(review.status_code, 200)
        self.assertEqual(review.get_json()["review"]["disposition"], "false_positive")
        saved = self.client.get("/api/monitor/status").get_json()["recent_observations"][0]
        self.assertEqual(saved["review"]["disposition"], "false_positive")
        self.assertEqual(saved["detection"]["prediction"], before)

        other_client = application.app.test_client()
        with other_client.session_transaction() as session:
            session["user_id"] = "collector-other-user"
            session["csrf_token"] = "other-collector-csrf"
        blocked = other_client.post(
            f"/api/network/analyses/{analysis_id}/review",
            json={"disposition": "true_positive"},
            headers={"X-CSRF-Token": "other-collector-csrf"},
        )
        self.assertEqual(blocked.status_code, 404)

    def test_flow_aggregation_segments_a_large_real_flow_before_upload(self):
        aggregator = FlowAggregator(flush_seconds=300, timeout_seconds=300, max_flows=100)
        packet = {
            "source_ip": "192.0.2.10", "destination_ip": "198.51.100.25",
            "source_port": 51000, "destination_port": 443, "protocol": "tcp",
            "packet_bytes": MAX_OBSERVATION_BYTES, "closed": False,
        }
        self.assertEqual(aggregator.record(packet, now=0), [])
        summaries = aggregator.record(packet, now=1)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["source_bytes"], MAX_OBSERVATION_BYTES)
        self.assertEqual(aggregator.flush()[0]["source_bytes"], MAX_OBSERVATION_BYTES)

    def test_private_setup_file_supplies_collector_credentials_without_a_terminal_command(self):
        config = {
            "format": "cyberdefenseai-live-collector-v1",
            "api_url": "https://security.example.test",
            "collector_id": "col_" + "a" * 32,
            "collector_token": "cdcol_private-token",
        }
        path = Path(self.temp_data.name) / "collector-setup.json"
        path.write_text(json.dumps(config), encoding="utf-8")

        self.assertEqual(load_setup_file(path), {
            "api_url": config["api_url"],
            "collector_id": config["collector_id"],
            "collector_token": config["collector_token"],
            "allow_insecure_http": False,
        })
        args = apply_setup_file(SimpleNamespace(
            config=str(path), api_url=None, collector_id=None, token=None, allow_insecure_http=False,
        ))
        self.assertEqual(args.api_url, config["api_url"])
        self.assertEqual(args.collector_id, config["collector_id"])
        self.assertEqual(args.token, config["collector_token"])
        self.assertFalse(args.allow_insecure_http)

    def test_legacy_loopback_setup_file_automatically_allows_local_development_only(self):
        config = {
            "format": "cyberdefenseai-live-collector-v1",
            "api_url": "http://127.0.0.1:5000",
            "collector_id": "col_" + "b" * 32,
            "collector_token": "cdcol_private-token",
        }
        path = Path(self.temp_data.name) / "local-collector-setup.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        args = apply_setup_file(SimpleNamespace(
            config=str(path), api_url=None, collector_id=None, token=None, allow_insecure_http=False,
        ))
        self.assertTrue(args.allow_insecure_http)

    def test_live_telemetry_page_offers_permission_first_setup_without_exposing_token_markup(self):
        page = self.client.get("/network/live").get_data(as_text=True)
        self.assertIn("Enable live telemetry", page)
        self.assertIn("start_live_collector.cmd", page)
        self.assertNotIn('id="collector-token"', page)
        script = Path(application.app.static_folder, "js", "network_live.js").read_text(encoding="utf-8")
        self.assertIn("downloadSetupFile", script)
        self.assertIn("start_capture: true", script)
        self.assertIn("Potential attack - low-priority review", script)

    def test_manual_and_live_ui_keep_the_raw_model_result_while_presenting_low_priority_review(self):
        manual_script = Path(application.app.static_folder, "js", "network_manual.js").read_text(encoding="utf-8")
        live_script = Path(application.app.static_folder, "js", "network_live.js").read_text(encoding="utf-8")
        self.assertIn("Potential attack - low-priority review", manual_script)
        self.assertIn("RAW MODEL RESULT", manual_script)
        self.assertIn("Potential attack - low-priority review", live_script)
        self.assertIn("Model result:", live_script)

    def test_dashboard_enablement_authorizes_capture_before_the_local_agent_connects(self):
        response = self.client.post(
            "/api/monitor/enrollment",
            json={"name": "Permission-first sensor", "start_capture": True},
            headers={"X-CSRF-Token": "collector-test-csrf"},
        )
        self.assertEqual(response.status_code, 201)
        collector = application.network_store.collectors_for_owner("collector-user")[0]
        self.assertEqual(collector["desired_state"], "running")
        self.assertEqual(collector["runtime_state"], "awaiting_agent")


class ManualNetworkWorkflowTests(unittest.TestCase):
    """Verify form contract → real engine → SQLite → history/statistics."""

    def setUp(self):
        self.temp_data = TemporaryDirectory()
        self.original_data_dir = application.app.config["DATA_DIR"]
        self.original_network_store = application.network_store
        application.app.config.update(TESTING=True, DATA_DIR=self.temp_data.name)
        application.network_store = NetworkStore(self.temp_data.name)
        with application.app.app_context():
            initialize_database()
        self.client = application.app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = "manual-workflow-user"
            session["csrf_token"] = "manual-workflow-csrf"

    def tearDown(self):
        application.network_store = self.original_network_store
        application.app.config["DATA_DIR"] = self.original_data_dir
        self.temp_data.cleanup()

    def test_manual_analysis_is_processed_saved_and_visible_in_history(self):
        headers = {"X-CSRF-Token": "manual-workflow-csrf"}
        response = self.client.post(
            "/api/manual-analysis",
            json={"source_ip": "192.0.2.10", "destination_ip": "198.51.100.25", "packet_size": 512, "protocol": "tcp"},
            headers=headers,
        )
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        result = payload["result"]
        self.assertTrue(result["analysis_id"])
        self.assertIn(result["detection"]["prediction"], {"Normal", "Attack"})
        self.assertIn("confidence", result["detection"])
        self.assertIn("risk_assessment", result)

        history = self.client.get("/api/history")
        self.assertEqual(history.status_code, 200)
        row = history.get_json()[0]
        self.assertEqual(row["analysis_id"], result["analysis_id"])
        self.assertEqual(row["source"], "manual")
        self.assertEqual(row["source_ip"], "192.0.2.10")
        self.assertEqual(row["protocol"], "tcp")
        self.assertIn(row["prediction"], {"Normal", "Attack"})

        latest = self.client.get("/api/latest-result")
        self.assertEqual(latest.status_code, 200)
        self.assertEqual(latest.get_json()["analysis_id"], result["analysis_id"])
        statistics = self.client.get("/api/statistics")
        self.assertEqual(statistics.status_code, 200)
        self.assertEqual(statistics.get_json()["total_analyses"], 1)

    def test_manual_api_preserves_validated_values_when_calling_the_engine(self):
        engine_result = {
            "status": "Normal",
            "detection": {"prediction": "Normal", "is_attack": False, "confidence": 75.0},
            "risk_assessment": {"risk_score": 0, "severity": "LOW"},
        }
        with patch.object(application.cyber_system, "analyze_network_traffic", return_value=engine_result) as analyze, \
                patch.object(application, "_send_network_high_risk_alert", return_value="Not sent"):
            response = self.client.post(
                "/api/manual-analysis",
                json={
                    "source_ip": "192.168.1.10",
                    "destination_ip": "192.168.1.20",
                    "packet_size": "512",
                    "protocol": "TCP",
                },
                headers={"X-CSRF-Token": "manual-workflow-csrf"},
            )

        self.assertEqual(response.status_code, 200)
        observation = analyze.call_args.args[0]
        self.assertEqual(observation["source_ip"], "192.168.1.10")
        self.assertEqual(observation["destination_ip"], "192.168.1.20")
        self.assertEqual(observation["packet_size"], 512)
        self.assertEqual(observation["protocol"], "tcp")
        self.assertEqual(observation["_owner_id"], "manual-workflow-user")


class EmailVerificationRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp_data = TemporaryDirectory()
        self.original_data_dir = application.app.config["DATA_DIR"]
        application.app.config.update(TESTING=True, DATA_DIR=self.temp_data.name)
        with application.app.app_context():
            initialize_database()
            with _connection() as connection:
                connection.execute(
                    "INSERT INTO social_users VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    ("unverified-user", "Unverified User", "unverified@example.test", "hash", 0, None, None, "2026-01-01T00:00:00+00:00", "user"),
                )
        self.client = application.app.test_client()
        with self.client.session_transaction() as session:
            session["pending_user_id"] = "unverified-user"

    def tearDown(self):
        application.app.config["DATA_DIR"] = self.original_data_dir
        self.temp_data.cleanup()

    @patch("social_defense._send_mail")
    def test_unverified_account_can_request_a_new_code(self, send_mail):
        page = self.client.get("/verify-otp").get_data(as_text=True)
        self.assertIn('id="resend-otp"', page)
        response = self.client.post("/api/auth/resend-otp", json={})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["success"])
        send_mail.assert_called_once()


if __name__ == "__main__":
    unittest.main()
