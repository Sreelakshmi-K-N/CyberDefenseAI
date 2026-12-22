from flask import Flask, render_template, jsonify, request, session, redirect, url_for
from functools import wraps
from time import perf_counter

from orchestrator import CyberDefenseOrchestrator
from social_defense import (
    social_defense, get_social_history, get_social_summary, _audit, admin_required,
    database_healthy, send_high_risk_alert,
)
from network_store import NetworkStore
from agents.social_intelligence.url_model import URLModelService

import os
from dotenv import load_dotenv

from datetime import datetime, timedelta
import ipaddress
import secrets
import math
import logging
import re
from uuid import UUID, uuid4
from rate_limiter import build_rate_limiter
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

# Load the .env file beside app.py, never relative to the launch directory.
# Configuration values, especially MAIL_PASSWORD, are never logged.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.path.join(BASE_DIR, ".env")
load_dotenv(dotenv_path=ENV_FILE, override=False)


# ============================================================
# FLASK APPLICATION
# ============================================================

app = Flask(__name__)
DEPLOYMENT_ENV = os.environ.get("CYBERDEFENSE_ENV", "development").lower()
configured_secret = os.environ.get("CYBERDEFENSE_SECRET_KEY") or os.environ.get("SECRET_KEY")
if DEPLOYMENT_ENV not in {"development", "testing", "production"}:
    raise RuntimeError("CYBERDEFENSE_ENV must be development, testing, or production.")


def _environment_flag(name, default=False):
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _configured_hosts():
    return tuple(host.strip().lower() for host in os.environ.get("CYBERDEFENSE_ALLOWED_HOSTS", "").split(",") if host.strip())


def _validate_production_configuration():
    weak_secrets = {"", "your-long-random-secret-here", "change-me", "secret", "password"}
    if not configured_secret or configured_secret.lower() in weak_secrets or len(configured_secret) < 32:
        raise RuntimeError("Set CYBERDEFENSE_SECRET_KEY to a unique random value of at least 32 characters before starting production.")
    if not _configured_hosts():
        raise RuntimeError("CYBERDEFENSE_ALLOWED_HOSTS is required in production (for example, security.example.com).")
    if not os.environ.get("CYBERDEFENSE_DATA_DIR"):
        raise RuntimeError("CYBERDEFENSE_DATA_DIR is required in production and must point to durable application storage.")
    missing_mail = [name for name in ("MAIL_SERVER", "MAIL_USERNAME", "MAIL_PASSWORD", "MAIL_DEFAULT_SENDER") if not os.environ.get(name)]
    if missing_mail:
        raise RuntimeError("Production email verification requires: " + ", ".join(missing_mail))


if DEPLOYMENT_ENV == "production":
    _validate_production_configuration()

DATA_DIR = os.path.abspath(os.environ.get("CYBERDEFENSE_DATA_DIR", BASE_DIR))
os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)


def _session_signing_secret():
    """Return an explicit secret or retain a development-only local secret.

    Production is deliberately handled by the fail-closed validation above.
    For local development, retaining an uncommitted secret in the protected data
    directory means a routine server reload does not unexpectedly invalidate a
    browser session that is currently using the dashboard.
    """
    if configured_secret:
        return configured_secret
    if DEPLOYMENT_ENV == "production":
        # Defensive guard: production validation should have raised already.
        raise RuntimeError("CYBERDEFENSE_SECRET_KEY is required in production.")

    secret_path = os.path.join(DATA_DIR, ".cyberdefense-development-secret")
    try:
        with open(secret_path, "r", encoding="utf-8") as secret_file:
            persisted_secret = secret_file.read().strip()
    except FileNotFoundError:
        persisted_secret = ""

    if persisted_secret:
        if len(persisted_secret) < 32:
            raise RuntimeError("Development session secret is invalid; remove .cyberdefense-development-secret and restart.")
        return persisted_secret

    development_secret = secrets.token_urlsafe(48)
    try:
        descriptor = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as secret_file:
            secret_file.write(development_secret)
        try:
            os.chmod(secret_path, 0o600)
        except OSError:
            pass
        return development_secret
    except FileExistsError:
        # A concurrent local process created the secret first; use that one.
        with open(secret_path, "r", encoding="utf-8") as secret_file:
            persisted_secret = secret_file.read().strip()
        if len(persisted_secret) < 32:
            raise RuntimeError("Development session secret is invalid; remove .cyberdefense-development-secret and restart.")
        return persisted_secret


app.config.update(
    # Production requires CYBERDEFENSE_SECRET_KEY. Development may use a local,
    # untracked file so an ordinary reload preserves signed browser sessions.
    SECRET_KEY=_session_signing_secret(),
    DATA_DIR=DATA_DIR,
    SESSION_COOKIE_NAME="cyberdefense_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=DEPLOYMENT_ENV == "production" or os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true",
    MAX_CONTENT_LENGTH=256 * 1024,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_REFRESH_EACH_REQUEST=False,
    PREFERRED_URL_SCHEME="https" if DEPLOYMENT_ENV == "production" else "http",
    MAIL_SERVER=os.environ.get("MAIL_SERVER"),
    MAIL_PORT=os.environ.get("MAIL_PORT", "587"),
    MAIL_USERNAME=os.environ.get("MAIL_USERNAME"),
    MAIL_PASSWORD=os.environ.get("MAIL_PASSWORD"),
    MAIL_DEFAULT_SENDER=os.environ.get("MAIL_DEFAULT_SENDER"),
    MAIL_USE_TLS=os.environ.get("MAIL_USE_TLS", "true").lower() == "true",
    HIGH_RISK_ALERT_THRESHOLD=os.environ.get("HIGH_RISK_ALERT_THRESHOLD", "71"),
    PASSWORD_RESET_OTP_MINUTES=os.environ.get("PASSWORD_RESET_OTP_MINUTES", "10"),
    BOOTSTRAP_ADMIN_EMAIL=os.environ.get("CYBERDEFENSE_BOOTSTRAP_ADMIN_EMAIL", "").strip().lower(),
    ALLOWED_HOSTS=_configured_hosts(),
    FORCE_HTTPS=_environment_flag("CYBERDEFENSE_FORCE_HTTPS", DEPLOYMENT_ENV == "production"),
)
logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
if _environment_flag("CYBERDEFENSE_TRUST_PROXY"):
    # Enable this only behind the controlled reverse proxy described in README.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.register_blueprint(social_defense)


@app.context_processor
def static_asset_helpers():
    """Version local scripts by their modification time for safe browser caching.

    HTML responses are not cached, while static files may be cached for a day.
    A changed asset therefore receives a new URL on the next page load instead
    of leaving a signed-in user with stale form behaviour after deployment.
    """
    def asset_url(filename):
        try:
            version = os.stat(os.path.join(app.static_folder, filename)).st_mtime_ns
        except OSError:
            version = "missing"
        return url_for("static", filename=filename, v=version)
    return {"asset_url": asset_url}

rate_limiter = build_rate_limiter(
    DEPLOYMENT_ENV, os.environ.get("REDIS_URL"),
    os.environ.get("CYBERDEFENSE_ALLOW_MEMORY_LIMITER", "true").lower() == "true",
)

# Lightweight, dependency-free protections suitable for this student demo.
# Use a shared limiter (Redis, etc.) before deploying with multiple workers.
_LIMITS = {"/api/auth/signup": (5, 600), "/api/auth/login": (5, 300), "/signin": (5, 300), "/api/auth/resend-otp": (5, 600),
           "/api/auth/verify-otp": (8, 600), "/api/auth/forgot-password": (5, 600),
           "/api/auth/forgot-password/verify": (8, 600), "/api/auth/reset-password": (5, 600),
           "/api/manual-analysis": (20, 300), "/api/network/full-flow-analysis": (10, 300),
           "/api/social/threat-intelligence": (20, 300),
           # A collector posts bounded summaries, not packets.  This ceiling
           # contains a compromised sensor without throttling ordinary flows.
           "/api/collector/v1/observations": (600, 60),
           "/api/collector/v1/control": (240, 60)}

@app.before_request
def protect_sensitive_requests():
    request.started_at = perf_counter()
    requested_id = request.headers.get("X-Request-ID", "")
    request.correlation_id = requested_id if re.fullmatch(r"[A-Za-z0-9._-]{8,128}", requested_id) else str(uuid4())

    allowed_hosts = app.config["ALLOWED_HOSTS"]
    host = request.host.split(":", 1)[0].lower()
    is_probe = request.path in {"/healthz", "/readyz"}
    if allowed_hosts and host not in allowed_hosts and not is_probe:
        return jsonify({"success": False, "error": "Invalid Host header."}), 400
    if app.config["FORCE_HTTPS"] and not request.is_secure and not is_probe:
        return redirect(request.url.replace("http://", "https://", 1), code=308)

    endpoint = request.path
    limit_policy = _LIMITS.get(endpoint)
    if re.fullmatch(r"/api/social/analyses/SM-[A-F0-9]{10}/review", endpoint):
        # Feedback is useful for model governance, but must not become a
        # high-volume write endpoint or a mechanism to overwrite evidence.
        limit_policy = (30, 300)
    if limit_policy:
        limit, seconds = limit_policy
        # Do not trust forwarded headers unless a separately configured proxy
        # middleware has validated them; remote_addr is the direct peer only.
        key = ("social_review_feedback" if endpoint.endswith("/review") else endpoint, request.remote_addr or "unknown")
        try:
            allowed = rate_limiter.allow(key, limit, seconds)
        except Exception:
            app.logger.exception("Rate-limit backend unavailable request_id=%s", request.correlation_id)
            return jsonify({"success": False, "error": "The service is temporarily unavailable.", "correlation_id": request.correlation_id}), 503
        if not allowed:
            return jsonify({"success": False, "error": "Too many requests. Please try again later."}), 429
    # The collector endpoint uses its own high-entropy bearer credential and
    # is intentionally callable without a browser session.  Every session-
    # authenticated state change remains protected by the CSRF token below.
    collector_upload = endpoint in {"/api/collector/v1/observations", "/api/collector/v1/control"}
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and session.get("csrf_token") and not collector_upload:
        token = request.headers.get("X-CSRF-Token", "")
        if not token or not secrets.compare_digest(token, session.get("csrf_token", "")):
            return jsonify({"success": False, "error": "Invalid or missing CSRF token."}), 403

@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Request-ID", getattr(request, "correlation_id", ""))
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; base-uri 'self'; connect-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; object-src 'none'; script-src 'self'; style-src 'self'")
    if request.path.startswith("/static/") and response.status_code == 200:
        response.headers.setdefault("Cache-Control", "public, max-age=86400")
    else:
        response.headers.setdefault("Cache-Control", "no-store, max-age=0")
    if DEPLOYMENT_ENV == "production":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    duration_ms = (perf_counter() - getattr(request, "started_at", perf_counter())) * 1000
    app.logger.info("request_complete request_id=%s method=%s path=%s status=%s duration_ms=%.1f", getattr(request, "correlation_id", "unknown"), request.method, request.path, response.status_code, duration_ms)
    return response

@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"success": False, "error": "Request body is too large."}), 413

@app.errorhandler(Exception)
def unhandled_error(error):
    if isinstance(error, HTTPException):
        return error
    app.logger.exception("Unhandled request error id=%s path=%s", getattr(request, "correlation_id", "unknown"), request.path)
    if request.path.startswith("/api/"):
        return jsonify({"success": False, "error": "An internal error occurred.", "correlation_id": getattr(request, "correlation_id", "unknown")}), 500
    return "An internal error occurred. Reference: " + getattr(request, "correlation_id", "unknown"), 500

@app.route("/api/csrf-token")
def csrf_token():
    # Authentication forms also need a token. Issuing a random token before a
    # user signs in lets the browser protect login, signup, OTP, and password
    # reset writes without failing when a prior/partial session already has a
    # token. The token is still session-bound and checked on every write.
    session.setdefault("csrf_token", secrets.token_urlsafe(32))
    return jsonify({"csrf_token": session["csrf_token"]})


# ============================================================
# PROJECT PATHS
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

network_store = NetworkStore(DATA_DIR, legacy_root=BASE_DIR)


# ============================================================
# INITIALIZE CYBER DEFENSE SYSTEM
# ============================================================

try:
    cyber_system = CyberDefenseOrchestrator()
    # Store a global reference that can be imported by other modules (e.g., the real‑time monitor).
    import sys
    sys.modules["global_orchestrator"] = cyber_system
except Exception:
    app.logger.exception("Cyber Defense system initialization failed.")
    cyber_system = None


# ============================================================
# MAIN DASHBOARD ROUTE
# ============================================================

def authenticated_page(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("social_defense.login_page"))
        return view(*args, **kwargs)
    return wrapped


def authenticated_api(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify({"success": False, "error": "Authentication is required."}), 401
        return view(*args, **kwargs)
    return wrapped


def _send_network_high_risk_alert(user_id, analysis_id, result, details):
    """Send one owner-only email when a saved network result is high risk."""
    assessment = result.get("risk_assessment") if isinstance(result, dict) else {}
    assessment = assessment if isinstance(assessment, dict) else {}
    return send_high_risk_alert(
        user_id,
        analysis_type="network traffic",
        analysis_id=analysis_id,
        severity=assessment.get("severity", "Unknown"),
        risk_score=assessment.get("risk_score"),
        details=details,
    )


def _network_stats_for_user(user_id):
    """Derive dashboard totals from only the requesting user's saved entries."""
    entries = network_store.history(user_id, limit=10_000)
    attacks = [x for x in entries if x.get("is_attack")]
    severity, attack_types, actions = {}, {}, {}
    for item in entries:
        for target, key in ((severity, "severity"), (attack_types, "attack_type"), (actions, "firewall_action")):
            value = item.get(key, "Unknown")
            if isinstance(value, dict):
                value = value.get("action", "Unknown")
            if value is None:
                value = "Unknown"
            target[value] = target.get(value, 0) + 1
    return {"total_analyses": len(entries), "attacks_detected": len(attacks), "normal_traffic": len(entries)-len(attacks),
            "attack_rate": round(100 * len(attacks) / len(entries), 2) if entries else 0,
            "average_risk_score": round(sum(float(x.get("risk_score", 0) or 0) for x in entries) / len(entries), 2) if entries else 0,
            "severity_distribution": severity, "attack_type_distribution": attack_types, "firewall_action_distribution": actions}


@app.route("/")
@authenticated_page
def dashboard():
    return render_template("overview.html")


@app.route("/network/manual")
@authenticated_page
def network_manual_page():
    return render_template("network_manual.html")


@app.route("/network/live")
@authenticated_page
def network_live_page():
    return render_template("network_live.html")


# ============================================================
# ANALYTICS PAGE
# ============================================================

@app.route("/analytics")
@authenticated_page
def analytics():
    # Keep analytics on the chart-driven dashboard.  The overview template is
    # deliberately data-only and is not suitable for the user-facing route.
    return render_template("analytics.html")


# ============================================================
# ANALYSIS HISTORY PAGE
# ============================================================

@app.route("/history")
@authenticated_page
def history():
    return render_template("analytics_history.html")


# ============================================================
# SYSTEM STATUS API
# ============================================================

@app.route("/api/status")
@authenticated_api
def system_status():
    model_status = "Available" if cyber_system else "Unavailable"
    full_flow_status = (
        cyber_system.detection_agent.full_flow_status() if cyber_system else {"available": False}
    )
    live_flow_status = (
        cyber_system.detection_agent.live_flow_status() if cyber_system else {"available": False}
    )
    return jsonify({
        "status": model_status,
        "message": "Network analysis models loaded." if cyber_system else "Network analysis models could not be initialized.",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "manual_binary_detector": model_status,
            "full_flow_attack_classifier": "Available for complete raw UNSW-NB15 flows" if full_flow_status["available"] else "Legacy 194-feature model only",
            "full_flow_explainability": "Legacy 194-feature detector only; unavailable for the selected full-flow binary model",
            "social_assessment": "Validated hybrid URL assessment" if URLModelService().status()["available"] else "Rule-based assessment",
            "latest_result_viewer": "Available",
            "live_monitor": "Available with the dedicated header-only binary model" if live_flow_status["available"] else "Collector model unavailable",
            "firewall_enforcement": "Recommendation-only response",
        },
    })


# ============================================================
# LATEST ANALYSIS RESULT API
# ============================================================

@app.route("/api/latest-result")
@authenticated_api
def latest_result():
    saved = network_store.latest(session["user_id"])
    if saved:
        return jsonify(saved)
    return jsonify({"status": "No analysis available", "message": "No saved network assessment is available yet."})


# ============================================================
# ANALYSIS HISTORY API
# ============================================================

@app.route("/api/history")
@authenticated_api
def get_history():
    try:
        limit = min(max(int(request.args.get("limit", 50)), 1), 100)
        offset = max(int(request.args.get("offset", 0)), 0)
    except ValueError:
        return jsonify({"error": "limit and offset must be integers."}), 400
    return jsonify(network_store.history(session["user_id"], limit=limit, offset=offset))


# ============================================================
# COMBINED NETWORK + AUTHENTICATED SOCIAL HISTORY API
# ============================================================

@app.route("/api/combined-history")
@authenticated_api
def get_combined_history():

    try:
        network_history = network_store.history(session["user_id"], limit=1000)
        social_history = []

        if session.get("user_id"):

            social_history = get_social_history(session["user_id"])

        combined_history = network_history + social_history

        combined_history.sort(

            key=lambda item: item.get("timestamp", ""),

            reverse=True

        )

        return jsonify(combined_history)


    except Exception:
        app.logger.exception("Unable to read combined history")
        return jsonify({"error": "History is temporarily unavailable."}), 500


# ============================================================
# DASHBOARD STATISTICS API
# ============================================================

@app.route("/api/statistics")
@authenticated_api
def get_statistics():

    try:
        # SQLite is the source of truth.  Legacy JSON is deliberately not
        # created by the web application and must never hide stored analyses.
        return jsonify(_network_stats_for_user(session["user_id"]))


    except Exception:
        app.logger.exception("Unable to read network statistics")


        return jsonify({

            "error":
            "Statistics are temporarily unavailable."

        }), 500


# ============================================================
# COMBINED NETWORK + AUTHENTICATED SOCIAL ANALYTICS API
# ============================================================

@app.route("/api/combined-statistics")
@authenticated_api
def get_combined_statistics():

    try:

        network = {

            "total_analyses": 0,

            "attacks_detected": 0,

            "normal_traffic": 0,

            "average_risk_score": 0,

            "severity_distribution": {},

            "attack_type_distribution": {},

            "firewall_action_distribution": {}

        }

        network.update(_network_stats_for_user(session["user_id"]))

        social = get_social_summary(session.get("user_id")) if session.get("user_id") else {

            "total_analyses": 0,

            "total_threats": 0,

            "high_risk_threats": 0,

            "average_risk_score": 0,

            "severity_distribution": {},

            "platform_distribution": {},

            "collection_mode": "Sign in to view personal social-media analysis data."

        }

        total_analyses = network["total_analyses"] + social["total_analyses"]

        total_threats = network["attacks_detected"] + social["total_threats"]

        weighted_risk = (

            (network["average_risk_score"] * network["attacks_detected"])

            + (social["average_risk_score"] * social["total_analyses"])

        )

        denominator = network["attacks_detected"] + social["total_analyses"]

        severity_distribution = dict(network["severity_distribution"])

        for severity, count in social["severity_distribution"].items():

            severity_distribution[severity] = severity_distribution.get(severity, 0) + count

        return jsonify({

            "total_analyses": total_analyses,

            "attacks_detected": total_threats,

            "normal_traffic": network["normal_traffic"] + (social["total_analyses"] - social["total_threats"]),

            "attack_rate": round((total_threats / total_analyses) * 100, 2) if total_analyses else 0,

            "average_risk_score": round(weighted_risk / denominator, 2) if denominator else 0,

            "severity_distribution": severity_distribution,

            "attack_type_distribution": network["attack_type_distribution"],

            "firewall_action_distribution": network["firewall_action_distribution"],

            "network": network,

            "social_media": social,

            "last_updated": datetime.now().isoformat()

        })


    except Exception:
        app.logger.exception("Unable to read combined statistics")
        return jsonify({"error": "Statistics are temporarily unavailable."}), 500


# ============================================================
# MANUAL NETWORK TRAFFIC ANALYSIS API
# ============================================================

@app.route(

    "/api/manual-analysis",

    methods=["POST"]

)
@authenticated_api
def manual_analysis():

    try:

        # ====================================================
        # CHECK CYBER SYSTEM
        # ====================================================

        if cyber_system is None:

            return jsonify({

                "success":
                False,

                "error":
                "Cyber Defense System is not initialized"

            }), 500


        # ====================================================
        # GET JSON DATA
        # ====================================================

        data = request.get_json(
            silent=True
        )


        if not data:

            return jsonify({

                "success":
                False,

                "error":
                "No data received"

            }), 400


        # ====================================================
        # GET INPUT VALUES
        # ====================================================

        source_ip = str(

            data.get(

                "source_ip",

                ""

            )

        ).strip()


        destination_ip = str(

            data.get(

                "destination_ip",

                ""

            )

        ).strip()


        packet_size = data.get(

            "packet_size",

            0

        )


        protocol = str(

            data.get(

                "protocol",

                "other"

            )

        ).strip().lower()


        # ====================================================
        # VALIDATE SOURCE IP
        # ====================================================

        if not source_ip or len(source_ip) > 45:

            return jsonify({

                "success":
                False,

                "error":
                "Source IP is required"

            }), 400


        # ====================================================
        # VALIDATE DESTINATION IP
        # ====================================================

        if not destination_ip or len(destination_ip) > 45:

            return jsonify({

                "success":
                False,

                "error":
                "Destination IP is required"

            }), 400


        # ====================================================
        # VALIDATE PACKET SIZE
        # ====================================================

        try:

            packet_size = int(
                packet_size
            )


        except (

            ValueError,

            TypeError

        ):

            return jsonify({

                "success":
                False,

                "error":
                "Source-to-destination flow bytes must be a valid number"

            }), 400


        if packet_size <= 0 or packet_size > 10_000_000:

            return jsonify({

                "success":
                False,

                "error": "Source-to-destination flow bytes must be between 1 and 10,000,000"

            }), 400


        # ====================================================
        # VALIDATE PROTOCOL
        # ====================================================

        allowed_protocols = [

            "tcp",

            "udp",

            "icmp",

            "other"

        ]


        if protocol not in allowed_protocols:

            protocol = "other"
        try:
            ipaddress.ip_address(source_ip)
            ipaddress.ip_address(destination_ip)
        except ValueError:
            return jsonify({"success": False, "error": "Source and destination must be valid IP addresses."}), 400


        # ====================================================
        # CREATE NETWORK DATA
        # ====================================================

        network_data = {

            "source_ip":
            source_ip,

            "destination_ip":
            destination_ip,

            "packet_size":
            packet_size,

            "protocol":
            protocol,

            "timestamp":
            datetime.now().isoformat(),
            "_owner_id": session["user_id"],

        }


        # ====================================================
        # RUN AI ANALYSIS
        # ====================================================

        result = cyber_system.analyze_network_traffic(network_data)


        # ====================================================
        # ENSURE LIVE TRAFFIC DATA
        # ====================================================

        if "live_traffic" not in result:

            result["live_traffic"] = {

                "source_ip":
                source_ip,

                "destination_ip":
                destination_ip,

                "packet_size":
                packet_size,

                "protocol":
                protocol,

                "timestamp":
                datetime.now().isoformat()

            }

        result["analysis_id"] = network_store.save(
            session["user_id"], "manual", network_data, result
        )
        result["email_alert_status"] = _send_network_high_risk_alert(
            session["user_id"],
            result["analysis_id"],
            result,
            f"Flow: {source_ip} → {destination_ip} ({protocol.upper()})",
        )


        app.logger.info("network_manual_analysis_completed request_id=%s", request.correlation_id)
        _audit("network_manual_analysis", "success", f"source={source_ip}; protocol={protocol}", session["user_id"])


        # ====================================================
        # RETURN RESULT
        # ====================================================

        return jsonify({

            "success":
            True,

            "message":
            "Network traffic analyzed successfully",

            "result":
            result

        })


    except Exception as error:

        _audit("network_manual_analysis", "failed", type(error).__name__, session.get("user_id"))

        app.logger.exception("Manual network analysis failed")


        return jsonify({

            "success":
            False,

            "error":
            "The network assessment could not be completed."

        }), 500


# ============================================================
# HEALTH CHECK API
# ============================================================

@app.route("/api/network/model-metadata")
@authenticated_api
@admin_required
def network_model_metadata():
    binary_features = list(getattr(getattr(cyber_system, "detection_agent", None), "feature_names", []))
    attack_features = list(getattr(getattr(cyber_system, "classification_agent", None), "feature_names", []))
    full_flow_status = cyber_system.detection_agent.full_flow_status() if cyber_system else {"available": False}
    live_flow_status = cyber_system.detection_agent.live_flow_status() if cyber_system else {"available": False}
    return jsonify({
        "manual_binary_detector": {"state": "Available" if cyber_system else "Unavailable", "input_schema": "source-to-destination flow bytes (packet_size), protocol", "feature_count": 5, "limitations": "Manual input provides a raw binary-model probability only; IP addresses are audit metadata, and full-flow category classification is unavailable."},
        "full_flow_models": {
            "state": "Available" if full_flow_status["available"] else "Legacy 194-feature model only",
            "raw_feature_count": len(getattr(getattr(cyber_system, "detection_agent", None), "full_flow_raw_feature_names", [])),
            "legacy_feature_count": len(binary_features),
            "attack_feature_count": len(attack_features),
            "input_schema": "exact raw 42-field UNSW-NB15 flow schema (preferred), or the legacy 194-feature numeric schema",
            "selected_detector": full_flow_status,
            "limitations": "Only complete compatible flow records are accepted. The selected binary detector does not currently have a matching explanation artifact.",
        },
        "live_header_flow_detector": {
            "state": "Available" if live_flow_status["available"] else "Unavailable",
            "input_schema": "protocol, source/reply bytes, source/reply packet counts, duration_ms",
            "selected_detector": live_flow_status,
            "limitations": "Header-only binary screen only. It does not inspect payloads, determine an attack category, or confirm an intrusion.",
        },
    })

@app.route("/api/network/full-flow-analysis", methods=["POST"])
@authenticated_api
def full_flow_analysis():
    if cyber_system is None:
        return jsonify({"error": "Network models are unavailable."}), 503
    payload = request.get_json(silent=True) or {}
    features = payload.get("features")
    agent = cyber_system.detection_agent
    legacy_expected = list(agent.feature_names)
    raw_expected = list(agent.full_flow_raw_feature_names)
    raw_categorical = {"proto", "service", "state"}
    if not isinstance(features, dict):
        return jsonify({"error": "features must be an object matching a supported full-flow schema.", "feature_count": len(legacy_expected), "raw_feature_count": len(raw_expected)}), 400
    try:
        if set(features) == set(raw_expected):
            if not agent.full_flow_available:
                return jsonify({"error": "The selected full-flow detector is unavailable.", "details": agent.full_flow_status()}), 503
            flow = {}
            for name in raw_expected:
                value = features[name]
                if name in raw_categorical:
                    value = str(value).strip()
                    if not value or len(value) > 64:
                        raise ValueError
                else:
                    value = float(value)
                    if not math.isfinite(value):
                        raise ValueError
                flow[name] = value
            input_schema = "raw-unsw-full-flow"
        elif set(features) == set(legacy_expected):
            flow = {name: float(features[name]) for name in legacy_expected}
            if not all(math.isfinite(value) for value in flow.values()):
                raise ValueError
            input_schema = "legacy-preprocessed-full-flow"
        else:
            return jsonify({
                "error": "features must contain either the raw 42-feature UNSW-NB15 schema or the legacy 194-feature numeric schema.",
                "feature_count": len(legacy_expected),
                "raw_feature_count": len(raw_expected),
            }), 400
    except (TypeError, ValueError):
        return jsonify({"error": "Numeric full-flow features must be finite and categorical features must be non-empty text."}), 400
    try:
        result = cyber_system.analyze_network_traffic(flow)
        result["analysis_id"] = network_store.save(
            session["user_id"], "validated-full-flow",
            {"feature_count": len(flow), "input_schema": input_schema}, result,
        )
        result["email_alert_status"] = _send_network_high_risk_alert(
            session["user_id"],
            result["analysis_id"],
            result,
            "Validated complete network-flow assessment.",
        )
    except Exception as error:
        _audit("network_full_flow_analysis", "failed", type(error).__name__, session.get("user_id"))
        app.logger.exception("Full-flow analysis failed request_id=%s", request.correlation_id)
        return jsonify({"success": False, "error": "The network assessment could not be completed.", "correlation_id": request.correlation_id}), 500
    _audit("network_full_flow_analysis", "success", "validated 194-feature flow", session["user_id"])
    return jsonify({"success": True, "result": result})

@app.route("/api/monitor/status")
@authenticated_api
def monitor_status():
    collectors = network_store.collectors_for_owner(session["user_id"])
    observations = network_store.recent_collector_observations(session["user_id"], limit=12)
    now = datetime.now().astimezone()
    for collector in collectors:
        try:
            last_seen = datetime.fromisoformat(collector["last_seen_at"]) if collector["last_seen_at"] else None
            collector["connected"] = bool(last_seen and (now - last_seen).total_seconds() <= 15)
        except ValueError:
            collector["connected"] = False
        if not collector["connected"] and not collector["revoked_at"] and collector["runtime_state"] not in {"awaiting_agent", "error"}:
            # Stored state is historic once the heartbeat expires; present an
            # honest transient state without overwriting last known telemetry.
            collector["runtime_state"] = "disconnected"
    if not collectors:
        state = "not_configured"
    elif any(item["runtime_state"] == "error" and not item["revoked_at"] for item in collectors):
        state = "error"
    elif any(item["desired_state"] == "running" and item["runtime_state"] == "capturing" and item["connected"] and not item["revoked_at"] for item in collectors):
        state = "active"
    elif any(item["desired_state"] == "running" and not item["revoked_at"] for item in collectors):
        state = "start_requested"
    elif any(item["desired_state"] == "stopped" and item["runtime_state"] == "capturing" and item["connected"] and not item["revoked_at"] for item in collectors):
        state = "stop_requested"
    else:
        state = "stopped"
    return jsonify({
        "state": state,
        "message": "The collector observes packet headers and flow counters only. Start and stop commands take effect when its connected agent next checks in. Firewall enforcement remains disabled.",
        "collectors": collectors,
        "recent_observations": observations,
    })


@app.route("/api/monitor/enrollment", methods=["POST"])
@authenticated_api
def enroll_collector():
    """Issue a one-time credential for a separately run, local collector."""
    payload = request.get_json(silent=True) or {}
    name = str(payload.get("name", "")).strip()
    start_capture = payload.get("start_capture", False)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}", name):
        return jsonify({"error": "Collector name must be 1-64 letters, numbers, spaces, dots, underscores, or hyphens."}), 400
    if not isinstance(start_capture, bool):
        return jsonify({"error": "start_capture must be true or false."}), 400
    desired_state = "running" if start_capture else "stopped"
    collector_id, token = network_store.create_collector(session["user_id"], name, desired_state)
    _audit("live_collector_enrolled", "success", f"collector={collector_id}; initial_state={desired_state}", session["user_id"])
    return jsonify({
        "success": True,
        "collector_id": collector_id,
        # This bearer token is intentionally returned only in this response.
        "token": token,
        "api_url": request.url_root.rstrip("/"),
        "message": "The private setup file contains this one-time credential. The local collector will begin only after its owner starts it and approves packet-capture permission.",
    }), 201


@app.route("/api/monitor/revoke", methods=["POST"])
@authenticated_api
def revoke_collector():
    payload = request.get_json(silent=True) or {}
    collector_id = str(payload.get("collector_id", ""))
    if not re.fullmatch(r"col_[a-f0-9]{32}", collector_id):
        return jsonify({"error": "Invalid collector identifier."}), 400
    if not network_store.revoke_collector(collector_id, session["user_id"]):
        return jsonify({"error": "Active collector not found."}), 404
    _audit("live_collector_revoked", "success", f"collector={collector_id}", session["user_id"])
    return jsonify({"success": True, "message": "Collector credential revoked."})


@app.route("/api/monitor/collector-state", methods=["POST"])
@authenticated_api
def set_collector_state():
    """Request capture start/stop from the separately running local agent."""
    payload = request.get_json(silent=True) or {}
    collector_id = str(payload.get("collector_id", ""))
    command = str(payload.get("command", "")).strip().lower()
    if not re.fullmatch(r"col_[a-f0-9]{32}", collector_id) or command not in {"start", "stop"}:
        return jsonify({"error": "A valid collector and start or stop command are required."}), 400
    desired_state = "running" if command == "start" else "stopped"
    if not network_store.set_collector_state(collector_id, session["user_id"], desired_state):
        return jsonify({"error": "Active collector not found."}), 404
    _audit("live_collector_state_changed", "success", f"collector={collector_id}; command={command}", session["user_id"])
    return jsonify({
        "success": True,
        "desired_state": desired_state,
        "message": f"{command.title()} requested. The connected collector will apply it on its next heartbeat.",
    })


@app.route("/api/network/analyses/<analysis_id>/review", methods=["POST"])
@authenticated_api
def review_live_network_analysis(analysis_id):
    """Save a human review for one owner-scoped live binary-screen result."""
    try:
        UUID(str(analysis_id))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid network analysis identifier."}), 400
    payload = request.get_json(silent=True) or {}
    disposition = str(payload.get("disposition", "")).strip().lower()
    notes = str(payload.get("notes", "")).strip()
    if disposition not in {"true_positive", "false_positive", "uncertain"}:
        return jsonify({"error": "Choose correct detection, false positive, or unsure."}), 400
    if len(notes) > 1000:
        return jsonify({"error": "Review notes must be at most 1000 characters."}), 400
    review = network_store.save_network_review(analysis_id, session["user_id"], disposition, notes)
    if review is None:
        return jsonify({"error": "Live network assessment not found."}), 404
    _audit("live_network_review", "success", f"analysis={analysis_id}; disposition={disposition}", session["user_id"])
    return jsonify({"success": True, "review": review})


def _collector_token():
    authorization = request.headers.get("Authorization", "")
    scheme, _, token = authorization.partition(" ")
    return token if scheme.lower() == "bearer" and token else ""


@app.route("/api/collector/v1/control")
def collector_control():
    """Authenticated heartbeat and command channel for a local collector."""
    collector_id = request.headers.get("X-Collector-ID", "")
    if not re.fullmatch(r"col_[a-f0-9]{32}", collector_id):
        return jsonify({"error": "Collector authentication failed."}), 401
    if not network_store.authenticate_collector(collector_id, _collector_token()):
        return jsonify({"error": "Collector authentication failed."}), 401
    runtime_state = request.args.get("state", "paused").strip().lower()
    try:
        network_store.record_collector_heartbeat(collector_id, runtime_state)
    except ValueError:
        return jsonify({"error": "Unsupported collector runtime state."}), 400
    desired_state = network_store.collector_command(collector_id)
    if desired_state is None:
        return jsonify({"error": "Collector authentication failed."}), 401
    return jsonify({"desired_state": desired_state, "poll_after_seconds": 5})


def _live_observation(payload):
    """Validate an intentionally small, header-only live-flow contract."""
    fields = {
        "observation_id", "source_ip", "destination_ip", "source_port", "destination_port", "protocol",
        "source_bytes", "destination_bytes", "source_packets", "destination_packets", "duration_ms",
    }
    if not isinstance(payload, dict) or set(payload) != fields:
        raise ValueError("A collector observation must contain exactly the documented flow-summary fields.")
    try:
        observation_id = str(payload["observation_id"])
        # UUID parsing rejects arbitrary replay keys and bounds the stored ID.
        UUID(observation_id)
        source_ip = str(ipaddress.ip_address(str(payload["source_ip"])))
        destination_ip = str(ipaddress.ip_address(str(payload["destination_ip"])))
        protocol = str(payload["protocol"]).strip().lower()
    except (KeyError, TypeError, ValueError):
        raise ValueError("Observation identity, addresses, or protocol are invalid.") from None
    if protocol not in {"tcp", "udp", "icmp", "other"}:
        raise ValueError("Unsupported protocol.")

    ranges = {
        "source_port": (0, 65535), "destination_port": (0, 65535),
        "source_bytes": (1, 10_000_000), "destination_bytes": (0, 10_000_000),
        "source_packets": (1, 10_000), "destination_packets": (0, 10_000),
        "duration_ms": (0, 300_000),
    }
    values = {"observation_id": observation_id, "source_ip": source_ip, "destination_ip": destination_ip, "protocol": protocol}
    for field, (minimum, maximum) in ranges.items():
        value = payload.get(field)
        if isinstance(value, bool):
            raise ValueError(f"{field} must be an integer.")
        try:
            value = int(value)
        except (TypeError, ValueError):
            raise ValueError(f"{field} must be an integer.") from None
        if value < minimum or value > maximum:
            raise ValueError(f"{field} is outside the accepted range.")
        values[field] = value
    return values


@app.route("/api/collector/v1/observations", methods=["POST"])
def receive_collector_observation():
    """Receive an authenticated summary from the external, least-privilege collector."""
    collector_id = request.headers.get("X-Collector-ID", "")
    if not re.fullmatch(r"col_[a-f0-9]{32}", collector_id):
        return jsonify({"error": "Collector authentication failed."}), 401
    owner_id = network_store.authenticate_collector(collector_id, _collector_token())
    if not owner_id:
        return jsonify({"error": "Collector authentication failed."}), 401
    try:
        observation = _live_observation(request.get_json(silent=True))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    if network_store.collector_command(collector_id) != "running":
        # A stop command prevents server-side persistence immediately, even if
        # one in-flight summary reaches us before the agent's next heartbeat.
        network_store.record_collector_heartbeat(collector_id, "paused")
        return jsonify({"success": True, "accepted": False, "state": "stopped"}), 202
    if network_store.collector_observation_exists(observation["observation_id"]):
        network_store.mark_collector_seen(collector_id)
        return jsonify({"success": True, "duplicate": True}), 200
    if cyber_system is None:
        return jsonify({"error": "Network models are temporarily unavailable."}), 503

    # Header-only collector flows use the separately trained six-field live
    # detector.  It uses all compatible flow counters but does not invent the
    # absent 42-field UNSW record or classify an attack category.
    network_data = {
        "source_ip": observation["source_ip"],
        "destination_ip": observation["destination_ip"],
        "protocol": observation["protocol"],
        "source_bytes": observation["source_bytes"],
        "destination_bytes": observation["destination_bytes"],
        "source_packets": observation["source_packets"],
        "destination_packets": observation["destination_packets"],
        "duration_ms": observation["duration_ms"],
        "_input_schema": "live-header-flow-v1",
        "timestamp": datetime.now().isoformat(),
        "_owner_id": owner_id,
    }
    try:
        result = cyber_system.analyze_network_traffic(network_data)
        result.setdefault("live_traffic", {}).update({
            "collector_id": collector_id,
            "source_port": observation["source_port"],
            "destination_port": observation["destination_port"],
            "source_bytes": observation["source_bytes"],
            "destination_bytes": observation["destination_bytes"],
            "source_packets": observation["source_packets"],
            "destination_packets": observation["destination_packets"],
            "duration_ms": observation["duration_ms"],
            "assessment_scope": "Header-only binary live-flow screen using protocol, bidirectional byte/packet counters, duration, packet size, imbalance, and rate. It is not a payload inspection or attack-category assessment.",
        })
        analysis_id = network_store.save_collector_observation(
            observation["observation_id"], collector_id, owner_id,
            {"collector_id": collector_id, **observation}, result,
        )
        network_store.mark_collector_seen(collector_id)
    except Exception as error:
        _audit("live_collector_observation", "failed", type(error).__name__, owner_id)
        app.logger.exception("Live collector observation failed request_id=%s", request.correlation_id)
        return jsonify({"error": "The live-flow assessment could not be completed.", "correlation_id": request.correlation_id}), 500

    if analysis_id is None:
        return jsonify({"success": True, "duplicate": True}), 200
    alert_status = _send_network_high_risk_alert(
        owner_id,
        analysis_id,
        result,
        f"Live flow: {observation['source_ip']} → {observation['destination_ip']} ({observation['protocol'].upper()})",
    )
    _audit("live_collector_observation", "success", f"collector={collector_id}; protocol={observation['protocol']}; packets={observation['source_packets'] + observation['destination_packets']}", owner_id)
    return jsonify({"success": True, "analysis_id": analysis_id, "assessment": "basic-live-flow", "email_alert_status": alert_status}), 201


@app.route("/healthz")
def liveness_check():
    """Unauthenticated liveness probe for the container orchestrator only."""
    return jsonify({"status": "ok"})


@app.route("/readyz")
def readiness_check():
    """Return 503 until required local dependencies are ready to serve work."""
    checks = {
        "models": cyber_system is not None,
        "network_store": network_store.healthy(),
        "social_store": database_healthy(),
    }
    try:
        checks["rate_limiter"] = rate_limiter.healthy()
    except Exception:
        app.logger.exception("Readiness rate-limit probe failed")
        checks["rate_limiter"] = False
    ready = all(checks.values())
    return jsonify({"status": "ready" if ready else "not_ready", "checks": checks}), 200 if ready else 503


@app.route("/api/health")
@authenticated_api
def health_check():

    mail_configured = all(
        app.config.get(key)
        for key in ("MAIL_SERVER", "MAIL_USERNAME", "MAIL_PASSWORD", "MAIL_DEFAULT_SENDER")
    )

    return jsonify({

        "application":
        "CyberDefense AI",

        "status":
        "healthy" if cyber_system and network_store.healthy() and database_healthy() else "degraded",

        "timestamp":
        datetime.now().isoformat(),

        "network_storage": "sqlite",

        # This is intentionally a boolean; no SMTP setting or secret is exposed.
        "mail_configured": mail_configured,
        "rate_limiter": getattr(rate_limiter, "mode", "unknown"),

    })


# ============================================================
# RUN APPLICATION
# ============================================================

if __name__ == "__main__":

    if DEPLOYMENT_ENV == "production":
        raise SystemExit("Production must be served by the configured WSGI server, not python app.py.")

    print(
        "\n=========================================="
    )


    print(
        "CYBERDEFENSE AI WEB DASHBOARD"
    )


    print(
        "=========================================="
    )


    print(
        "\nOpen your browser and visit:"
    )


    print(
        "http://127.0.0.1:5000"
    )


    print(
        "\nAvailable Pages:"
    )


    print(
        "Dashboard  ->  http://127.0.0.1:5000/"
    )


    print(
        "Analytics  ->  http://127.0.0.1:5000/analytics"
    )


    print(
        "History    ->  http://127.0.0.1:5000/history"
    )


    print(
        "\nAvailable APIs:"
    )


    print(
        "GET  /api/status"
    )


    print(
        "GET  /api/latest-result"
    )


    print(
        "GET  /api/history"
    )


    print(
        "GET  /api/statistics"
    )


    print(
        "GET  /api/health"
    )


    print(
        "POST /api/manual-analysis"
    )


    print(
        "\nStarting Flask server..."
    )


    app.run(

        debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true",

        host="127.0.0.1",

        port=int(os.environ.get("CYBERDEFENSE_PORT", "5000"))

    )
