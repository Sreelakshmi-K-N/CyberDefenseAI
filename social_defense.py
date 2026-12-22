"""Authentication, manual social-media analysis, and report delivery."""

import csv
import hashlib
import io
import json
import os
import re
import secrets
import smtplib
import sqlite3
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from uuid import uuid4

from flask import Blueprint, current_app, jsonify, redirect, render_template, request, session, url_for, send_file
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from werkzeug.security import check_password_hash, generate_password_hash

from agents.social_intelligence.investigation_orchestrator import SocialInvestigationOrchestrator
from agents.social_intelligence.url_features import normalise_url
from agents.social_intelligence.url_model import URLModelService
from mcp_tools.social_investigation_tools import URLReputationTool

social_defense = Blueprint("social_defense", __name__)


def _database_path():
    return os.path.join(current_app.config.get("DATA_DIR", current_app.root_path), "social_defense.db")


def _connection():
    connection = sqlite3.connect(_database_path(), timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    return connection


def database_healthy():
    """Run a minimal, read-only SQLite probe for application readiness."""
    try:
        with _connection() as connection:
            connection.execute("SELECT 1").fetchone()
        return True
    except sqlite3.Error:
        return False


def _now():
    return datetime.now(timezone.utc).isoformat()


def _current_user_id():
    return session.get("user_id")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if _current_user_id():
            return view(*args, **kwargs)
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "error": "Authentication is required."}), 401
        return redirect(url_for("social_defense.login_page"))
    return wrapped


def admin_required(view):
    """Allow operational data only to an existing, server-designated admin."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = _current_user_id()
        if not user_id:
            return jsonify({"success": False, "error": "Authentication is required."}), 401
        with _connection() as connection:
            user = connection.execute("SELECT role FROM social_users WHERE id=?", (user_id,)).fetchone()
        if not user or user["role"] != "admin":
            return jsonify({"success": False, "error": "Administrator access is required."}), 403
        return view(*args, **kwargs)
    return wrapped


def initialize_database():
    """Create missing tables and indexes without modifying or deleting existing data."""
    with _connection() as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS social_users (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
                password_hash TEXT, email_verified INTEGER NOT NULL DEFAULT 0,
                otp_hash TEXT, otp_expires_at TEXT, created_at TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user'
            );
            CREATE TABLE IF NOT EXISTS otp_events (
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL, sent_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, FOREIGN KEY(user_id) REFERENCES social_users(id)
            );
            CREATE TABLE IF NOT EXISTS login_attempts (
                email TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0,
                window_started_at TEXT NOT NULL, locked_until TEXT
            );
            CREATE TABLE IF NOT EXISTS password_reset_otps (
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL, otp_hash TEXT NOT NULL,
                created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT,
                verified_at TEXT, failed_attempts INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(user_id) REFERENCES social_users(id)
            );
            CREATE TABLE IF NOT EXISTS social_analysis_results (
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL, platform TEXT NOT NULL,
                account_url TEXT NOT NULL, content TEXT, threat_detected INTEGER NOT NULL,
                risk_score INTEGER NOT NULL, severity TEXT NOT NULL, threat_type TEXT NOT NULL,
                confidence INTEGER NOT NULL, reason TEXT NOT NULL, recommended_action TEXT NOT NULL,
                decision TEXT NOT NULL, created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES social_users(id)
            );
            CREATE TABLE IF NOT EXISTS security_reports (
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL, threat_id TEXT NOT NULL,
                report_json TEXT NOT NULL, created_at TEXT NOT NULL, alert_status TEXT NOT NULL,
                file_path TEXT, FOREIGN KEY(user_id) REFERENCES social_users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_analysis_results_user ON social_analysis_results(user_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_security_reports_user ON security_reports(user_id, created_at);
            CREATE TABLE IF NOT EXISTS audit_log (
                id TEXT PRIMARY KEY, user_id TEXT, action TEXT NOT NULL,
                outcome TEXT NOT NULL, details TEXT, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_log_user ON audit_log(user_id, created_at);
            CREATE TABLE IF NOT EXISTS social_cases (
                id TEXT PRIMARY KEY, analysis_id TEXT NOT NULL UNIQUE, user_id TEXT NOT NULL,
                platform TEXT NOT NULL, entity_key TEXT, input_hash TEXT NOT NULL,
                risk_score INTEGER NOT NULL, threat_level TEXT NOT NULL,
                rule_set_version TEXT, model_version TEXT, assessment_mode TEXT NOT NULL,
                created_at TEXT NOT NULL, FOREIGN KEY(user_id) REFERENCES social_users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_social_cases_user_entity ON social_cases(user_id, entity_key, created_at);
            CREATE TABLE IF NOT EXISTS social_evidence (
                id TEXT PRIMARY KEY, case_id TEXT NOT NULL, kind TEXT NOT NULL,
                source TEXT NOT NULL, signal TEXT NOT NULL, artifact_url TEXT,
                created_at TEXT NOT NULL, FOREIGN KEY(case_id) REFERENCES social_cases(id)
            );
            CREATE INDEX IF NOT EXISTS idx_social_evidence_case ON social_evidence(case_id, created_at);
            CREATE TABLE IF NOT EXISTS social_correlations (
                id TEXT PRIMARY KEY, case_id TEXT NOT NULL, related_case_id TEXT NOT NULL,
                relation_type TEXT NOT NULL, confidence TEXT NOT NULL, evidence_json TEXT NOT NULL,
                created_at TEXT NOT NULL, FOREIGN KEY(case_id) REFERENCES social_cases(id),
                FOREIGN KEY(related_case_id) REFERENCES social_cases(id)
            );
            CREATE INDEX IF NOT EXISTS idx_social_correlations_case ON social_correlations(case_id, created_at);
            CREATE TABLE IF NOT EXISTS social_review_feedback (
                id TEXT PRIMARY KEY, analysis_id TEXT NOT NULL UNIQUE, user_id TEXT NOT NULL,
                disposition TEXT NOT NULL CHECK(disposition IN ('true_positive', 'false_positive', 'uncertain')),
                notes TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                FOREIGN KEY(analysis_id) REFERENCES social_analysis_results(id),
                FOREIGN KEY(user_id) REFERENCES social_users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_social_review_feedback_user ON social_review_feedback(user_id, updated_at);
            CREATE TABLE IF NOT EXISTS social_model_observations (
                id TEXT PRIMARY KEY, analysis_id TEXT NOT NULL, user_id TEXT NOT NULL,
                url_hash TEXT NOT NULL, model_version TEXT, hybrid_probability REAL NOT NULL,
                prediction TEXT NOT NULL, feature_json TEXT NOT NULL, created_at TEXT NOT NULL,
                UNIQUE(analysis_id, url_hash),
                FOREIGN KEY(analysis_id) REFERENCES social_analysis_results(id),
                FOREIGN KEY(user_id) REFERENCES social_users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_social_model_observations_created ON social_model_observations(created_at, model_version);
        """)
        if "role" not in {row[1] for row in connection.execute("PRAGMA table_info(social_users)")}:
            connection.execute("ALTER TABLE social_users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
        bootstrap_email = current_app.config.get("BOOTSTRAP_ADMIN_EMAIL")
        if bootstrap_email:
            connection.execute("UPDATE social_users SET role='admin' WHERE email=? AND email_verified=1", (bootstrap_email,))


def _audit(action, outcome="success", details="", user_id=None):
    """Write a minimal security audit event; never store passwords, OTPs, or tokens."""
    try:
        with _connection() as connection:
            connection.execute(
                "INSERT INTO audit_log VALUES (?, ?, ?, ?, ?, ?)",
                (str(uuid4()), user_id or _current_user_id(), action, outcome, str(details)[:500], _now()),
            )
    except sqlite3.Error:
        current_app.logger.exception("Could not write audit event")


def _valid_email(email):
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email))


def _valid_password(password):
    """Require a practical minimum without storing or logging the value."""
    return len(password) >= 12 and any(char.islower() for char in password) and any(char.isupper() for char in password) and any(char.isdigit() for char in password)


def _login_is_locked(connection, email):
    row = connection.execute("SELECT locked_until FROM login_attempts WHERE email=?", (email,)).fetchone()
    if not row or not row["locked_until"]:
        return False
    try:
        return datetime.fromisoformat(row["locked_until"]) > datetime.now(timezone.utc)
    except ValueError:
        # A malformed historic row must never lock an account indefinitely.
        return False


def _record_failed_login(connection, email):
    """Lock an account identifier after repeated failures without exposing it."""
    now = datetime.now(timezone.utc)
    row = connection.execute("SELECT attempts, window_started_at FROM login_attempts WHERE email=?", (email,)).fetchone()
    if not row or (now - datetime.fromisoformat(row["window_started_at"])).total_seconds() > 15 * 60:
        attempts = 1
        window_started_at = now.isoformat()
    else:
        attempts = int(row["attempts"]) + 1
        window_started_at = row["window_started_at"]
    locked_until = (now + timedelta(minutes=15)).isoformat() if attempts >= 5 else None
    connection.execute(
        "INSERT INTO login_attempts(email, attempts, window_started_at, locked_until) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(email) DO UPDATE SET attempts=excluded.attempts, window_started_at=excluded.window_started_at, locked_until=excluded.locked_until",
        (email, attempts, window_started_at, locked_until),
    )
    return bool(locked_until)


def _clear_login_failures(connection, email):
    connection.execute("DELETE FROM login_attempts WHERE email=?", (email,))


def _mail_configuration_error():
    required = ("MAIL_SERVER", "MAIL_USERNAME", "MAIL_PASSWORD", "MAIL_DEFAULT_SENDER")
    if any(not current_app.config.get(key) for key in required):
        return "Email is not configured. Add the SMTP settings to .env and restart the application."
    return None


def _send_mail(recipient, subject, body, attachment=None):
    setup_error = _mail_configuration_error()
    if setup_error:
        raise RuntimeError(setup_error)
    message = EmailMessage()
    message["Subject"], message["From"], message["To"] = subject, current_app.config["MAIL_DEFAULT_SENDER"], recipient
    message.set_content(body)
    if attachment and os.path.isfile(attachment):
        with open(attachment, "rb") as report_file:
            message.add_attachment(report_file.read(), maintype="application", subtype="pdf", filename=os.path.basename(attachment))
    with smtplib.SMTP(current_app.config["MAIL_SERVER"], int(current_app.config.get("MAIL_PORT", 587)), timeout=15) as server:
        if current_app.config.get("MAIL_USE_TLS", True):
            server.starttls()
        server.login(current_app.config["MAIL_USERNAME"], current_app.config["MAIL_PASSWORD"])
        server.send_message(message)


def _is_high_risk(severity, risk_score):
    """Return true only for a result the application has classified as high risk."""
    if str(severity or "").strip().lower() == "high":
        return True
    try:
        threshold = int(current_app.config.get("HIGH_RISK_ALERT_THRESHOLD", 71))
        return float(risk_score) >= threshold
    except (TypeError, ValueError):
        return False


def send_high_risk_alert(user_id, *, analysis_type, analysis_id, severity, risk_score, details, attachment=None):
    """Notify the verified owner after a high-risk assessment without blocking it on SMTP failures."""
    if not _is_high_risk(severity, risk_score):
        return "Not required"
    with _connection() as connection:
        user = connection.execute(
            "SELECT name, email FROM social_users WHERE id=? AND email_verified=1", (user_id,)
        ).fetchone()
    if not user:
        return "Email notification unavailable"
    subject = "CyberDefense AI: High-risk security alert"
    body = (
        f"Hello {user['name']},\n\n"
        f"A {analysis_type} assessment was classified as HIGH risk.\n"
        f"Risk score: {risk_score}%\n"
        f"Severity: {severity}\n"
        f"Analysis ID: {analysis_id}\n"
        f"Details: {details}\n\n"
        "Review the assessment in your CyberDefense AI dashboard and follow the recommended action."
    )
    try:
        _send_mail(user["email"], subject, body, attachment)
    except (RuntimeError, OSError, smtplib.SMTPException):
        current_app.logger.warning("High-risk email alert could not be sent for analysis_id=%s", analysis_id)
        return "Email notification unavailable"
    _audit("high_risk_email_alert", "success", f"analysis_id={analysis_id}", user_id)
    return "Email sent"


def _otp_expiry():
    return (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()


def _password_reset_expiry():
    try:
        minutes = max(1, int(current_app.config.get("PASSWORD_RESET_OTP_MINUTES", 10)))
    except (TypeError, ValueError):
        minutes = 10
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


def _create_and_send_otp(connection, user):
    last = connection.execute("SELECT sent_at FROM otp_events WHERE user_id = ? ORDER BY sent_at DESC LIMIT 1", (user["id"],)).fetchone()
    if last and (datetime.now(timezone.utc) - datetime.fromisoformat(last["sent_at"])).total_seconds() < 60:
        raise RuntimeError("Please wait 60 seconds before requesting another code.")
    code = f"{secrets.randbelow(1_000_000):06d}"
    connection.execute("UPDATE social_users SET otp_hash = ?, otp_expires_at = ? WHERE id = ?", (generate_password_hash(code), _otp_expiry(), user["id"]))
    _send_mail(user["email"], "CyberDefense AI - Email Verification OTP", f"Hello {user['name']},\n\nYour verification code is: {code}\n\nIt expires in 5 minutes.")
    connection.execute("INSERT INTO otp_events VALUES (?, ?, ?, 0)", (str(uuid4()), user["id"], _now()))
    session["pending_user_id"] = user["id"]


def _report_path(report_id):
    directory = os.path.join(current_app.config.get("DATA_DIR", current_app.root_path), "reports")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    return os.path.join(directory, f"{report_id}.pdf")


def _write_pdf_report(report_id, report):
    """Create a polished, two-page security report from a completed analysis."""
    path = _report_path(report_id)
    pdf = canvas.Canvas(path, pagesize=letter, pageCompression=1)
    width, height = letter
    violet, mint, ink, muted = colors.HexColor("#6D28D9"), colors.HexColor("#0F766E"), colors.HexColor("#291D3B"), colors.HexColor("#756A87")
    risk = int(report.get("risk_score", 0) or 0)
    risk_color = colors.HexColor("#DC2626") if risk >= 70 else colors.HexColor("#B45309") if risk >= 30 else mint

    def header(page):
        pdf.setFillColor(colors.HexColor("#31135B")); pdf.rect(0, height - 92, width, 92, fill=1, stroke=0)
        pdf.setFillColor(colors.white); pdf.setFont("Helvetica-Bold", 17); pdf.drawString(48, height - 48, "CYBERDEFENSE AI")
        pdf.setFillColor(colors.HexColor("#C4B5FD")); pdf.setFont("Helvetica-Bold", 8); pdf.drawRightString(width - 48, height - 45, "SECURITY ANALYSIS REPORT")
        pdf.setFillColor(colors.HexColor("#E9DFFF")); pdf.setFont("Helvetica", 8); pdf.drawRightString(width - 48, height - 61, f"Report ID  {report_id}")
        pdf.setFillColor(muted); pdf.setFont("Helvetica", 8); pdf.drawString(48, 30, "Confidential security assessment generated by CyberDefense AI")
        pdf.drawRightString(width - 48, 30, f"Page {page}")

    header(1)
    pdf.setFillColor(ink); pdf.setFont("Helvetica-Bold", 24); pdf.drawString(48, height - 135, "Social Media Threat Assessment")
    pdf.setFillColor(muted); pdf.setFont("Helvetica", 10)
    pdf.drawString(48, height - 154, str(report.get("assessment_method", "Evidence-based assessment of submitted content."))[:95])
    pdf.setFillColor(colors.HexColor("#F6F2FF")); pdf.roundRect(48, height - 270, width - 96, 82, 14, fill=1, stroke=0)
    pdf.setFillColor(ink); pdf.setFont("Helvetica-Bold", 9); pdf.drawString(68, height - 215, "RISK SCORE")
    pdf.setFillColor(risk_color); pdf.setFont("Helvetica-Bold", 34); pdf.drawString(68, height - 252, f"{risk}%")
    pdf.setFillColor(ink); pdf.setFont("Helvetica-Bold", 10); pdf.drawString(190, height - 215, "THREAT CLASSIFICATION")
    pdf.setFont("Helvetica", 12); pdf.drawString(190, height - 238, str(report.get("threat_type", "No threats detected"))[:55])
    pdf.setFillColor(muted); pdf.setFont("Helvetica-Bold", 9); pdf.drawString(190, height - 257, f"{report.get('risk_level', 'LOW')} RISK  ·  {report.get('decision', 'No action required')}")
    pdf.setFillColor(ink); pdf.setFont("Helvetica-Bold", 13); pdf.drawString(48, height - 306, "Assessment profile")
    confidence = report.get("detection_confidence")
    confidence_available = str(report.get("confidence_status", "")).startswith("calibrated URL prediction available")
    profile = [
        ("Platform", report.get("platform", "Not available")),
        ("Profile / account", report.get("account_url", "Not available")),
        ("URL model likelihood", f"{confidence}%" if confidence_available and confidence is not None else "Not evaluated"),
        ("Analysis time", str(report.get("detection_time", "Not available")).replace("T", " ")[:19]),
    ]
    y = height - 333
    for label, value in profile:
        pdf.setFillColor(colors.HexColor("#FAF9FD")); pdf.roundRect(48, y - 26, width - 96, 34, 6, fill=1, stroke=0)
        pdf.setFillColor(muted); pdf.setFont("Helvetica-Bold", 8); pdf.drawString(61, y - 5, label.upper())
        pdf.setFillColor(ink); pdf.setFont("Helvetica", 9); pdf.drawString(182, y - 5, str(value)[:70]); y -= 43
    pdf.setFillColor(ink); pdf.setFont("Helvetica-Bold", 13); pdf.drawString(48, y - 5, "Executive summary")
    text = pdf.beginText(48, y - 28); text.setFont("Helvetica", 10); text.setFillColor(muted)
    for line in pdf.beginText().getTextLines() if False else []: pass
    summary = str(report.get("analysis_details", "No suspicious indicators were detected."))
    words, line = summary.split(), ""
    for word in words:
        candidate = f"{line} {word}".strip()
        if pdf.stringWidth(candidate, "Helvetica", 10) > width - 96: text.textLine(line); line = word
        else: line = candidate
    if line: text.textLine(line)
    pdf.drawText(text)
    pdf.showPage()
    header(2)
    pdf.setFillColor(ink); pdf.setFont("Helvetica-Bold", 18); pdf.drawString(48, height - 135, "Recommended response")
    pdf.setFillColor(colors.HexColor("#F0FDFA")); pdf.roundRect(48, height - 280, width - 96, 112, 14, fill=1, stroke=0)
    pdf.setFillColor(mint); pdf.setFont("Helvetica-Bold", 9); pdf.drawString(68, height - 196, "PRIORITY ACTION")
    action = str(report.get("recommended_action", "Continue standard security monitoring."))
    text = pdf.beginText(68, height - 220); text.setFont("Helvetica", 11); text.setFillColor(ink)
    line = ""
    for word in action.split():
        candidate = f"{line} {word}".strip()
        if pdf.stringWidth(candidate, "Helvetica", 11) > width - 136: text.textLine(line); line = word
        else: line = candidate
    if line: text.textLine(line)
    pdf.drawText(text)
    pdf.setFillColor(ink); pdf.setFont("Helvetica-Bold", 13); pdf.drawString(48, height - 325, "Recommended next steps")
    steps = ["Validate the account and linked content before taking action.", "Preserve relevant evidence and follow your incident-response procedure.", "Use the threat reports dashboard to retain the analysis record and exports."]
    y = height - 356
    for index, step in enumerate(steps, 1):
        pdf.setFillColor(violet); pdf.circle(61, y + 3, 11, fill=1, stroke=0); pdf.setFillColor(colors.white); pdf.setFont("Helvetica-Bold", 9); pdf.drawCentredString(61, y, str(index))
        pdf.setFillColor(muted); pdf.setFont("Helvetica", 10); pdf.drawString(83, y, step); y -= 43
    pdf.setFillColor(colors.HexColor("#F7F5FB")); pdf.roundRect(48, 130, width - 96, 66, 10, fill=1, stroke=0)
    pdf.setFillColor(ink); pdf.setFont("Helvetica-Bold", 10); pdf.drawString(65, 171, "Important note")
    pdf.setFillColor(muted); pdf.setFont("Helvetica", 9); pdf.drawString(65, 152, "This report supports human security review. Confirm findings before enforcing account or content actions.")
    evidence = report.get("evidence") or []
    if evidence:
        pdf.showPage()
        header(3)
        pdf.setFillColor(ink); pdf.setFont("Helvetica-Bold", 18); pdf.drawString(48, height - 135, "Evidence appendix")
        pdf.setFillColor(muted); pdf.setFont("Helvetica", 9)
        method = str(report.get("assessment_method", "Rule evidence"))
        pdf.drawString(48, height - 155, f"Assessment method: {method[:90]}")
        confidence_note = str(report.get("confidence_status", ""))
        pdf.drawString(48, height - 170, f"Model confidence status: {confidence_note[:90]}")
        y = height - 204
        for item in evidence[:14]:
            source = str(item.get("source", "unknown"))[:36]
            signal = str(item.get("signal", ""))
            prefix = f"{item.get('id', 'EV')}  [{source}]  "
            words, line = signal.split(), prefix
            for word in words:
                candidate = f"{line} {word}".strip()
                if pdf.stringWidth(candidate, "Helvetica", 9) > width - 96:
                    pdf.drawString(48, y, line[:140]); y -= 13; line = word
                else:
                    line = candidate
            if line:
                pdf.drawString(48, y, line[:140]); y -= 19
            if y < 70:
                break
        if len(evidence) > 14 and y >= 70:
            pdf.setFillColor(muted); pdf.setFont("Helvetica-Oblique", 8); pdf.drawString(48, y, f"{len(evidence) - 14} additional evidence item(s) are included in the JSON evidence export.")
    pdf.save()
    return path


def _build_report(user_id, result, analysis_id):
    return {
        "analysis_id": analysis_id, "user_id": user_id, "platform": result["platform"],
        "account_url": result["account_url"], "threat_type": result["threat_type"],
        "detection_confidence": result["confidence"], "confidence_status": result.get("confidence_status"), "risk_score": result["risk_score"],
        "risk_level": result["severity"], "analysis_details": result["reason"],
        "recommended_action": result["recommended_action"], "decision": result["decision"],
        "assessment_method": result.get("assessment_method", "Rule evidence"),
        "rule_set_version": result.get("rule_set_version"),
        "model_status": result.get("model_status", {}),
        "model_predictions": result.get("model_predictions", []),
        "tool_results": result.get("tool_results", []),
        "evidence": result.get("evidence", []),
        "correlations": result.get("correlations", []),
        "llm_investigation": result.get("llm_investigation", {}),
        "mandatory_human_review": bool(result.get("mandatory_human_review")),
        "scoring": result.get("scoring", {}),
        "detection_time": _now(),
    }


def _entity_key(value):
    """A conservative handle key for same-user, cross-platform correlation."""
    value = str(value or "").strip().lower().rstrip("/")
    if not value:
        return ""
    candidate = value.rsplit("/", 1)[-1].lstrip("@")
    return candidate[:128] if re.fullmatch(r"[a-z0-9._-]{1,128}", candidate) else ""


def _input_hash(data):
    selected = {key: data.get(key, "") for key in ("platform", "username_or_url", "username", "bio", "posts", "url", "followers", "following", "account_age_days", "default_profile_picture")}
    encoded = json.dumps(selected, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _authorised_correlations(user_id, platform, account_url, username):
    """Link only a signed-in user's prior submitted cases; never scrape platforms."""
    key = _entity_key(username) or _entity_key(account_url)
    if not key:
        return []
    with _connection() as connection:
        rows = connection.execute(
            "SELECT id, platform FROM social_cases WHERE user_id=? AND entity_key=? AND platform<>? ORDER BY created_at DESC LIMIT 20",
            (user_id, key, platform.title()),
        ).fetchall()
    return [
        {"related_case_id": row["id"], "relation_type": "same_submitted_handle", "confidence": "candidate", "evidence": {"entity_key": key, "scope": "same signed-in user's authorised submissions only"}}
        for row in rows
    ]


def _persist_investigation(connection, user_id, analysis_id, platform, account_url, submitted, intelligence):
    case_id = str(intelligence["case_id"])
    entity = _entity_key(submitted.get("username")) or _entity_key(account_url)
    model_status = intelligence.get("model_status") or {}
    connection.execute(
        "INSERT INTO social_cases VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (case_id, analysis_id, user_id, platform.title(), entity, _input_hash(submitted), int(intelligence["risk_score"]), str(intelligence["threat_level"]), intelligence.get("rule_set_version"), model_status.get("model_version"), model_status.get("mode", "rules_only"), _now()),
    )
    for evidence in intelligence.get("evidence", []):
        connection.execute(
            "INSERT INTO social_evidence VALUES (?,?,?,?,?,?,?)",
            (str(evidence.get("id") or "EV-" + uuid4().hex[:10].upper()), case_id, str(evidence.get("kind", "unknown"))[:32], str(evidence.get("source", "unknown"))[:128], str(evidence.get("signal", ""))[:1000], str(evidence.get("url", ""))[:2048] or None, _now()),
        )
    for correlation in intelligence.get("correlations", []):
        connection.execute(
            "INSERT INTO social_correlations VALUES (?,?,?,?,?,?,?)",
            (str(uuid4()), case_id, str(correlation["related_case_id"]), str(correlation["relation_type"])[:64], str(correlation.get("confidence", "candidate"))[:32], json.dumps(correlation.get("evidence", {})), _now()),
        )
    # Persist only numeric lexical URL features for drift monitoring. The URL
    # itself and submitted post text are deliberately excluded from telemetry.
    for prediction in intelligence.get("model_predictions", []):
        features = prediction.get("evidence", {}).get("features", {})
        if not prediction.get("available") or not isinstance(features, dict):
            continue
        safe_features = {
            str(key): float(value) for key, value in features.items()
            if isinstance(value, (int, float)) and not isinstance(value, bool)
        }
        url_hash = hashlib.sha256(str(prediction.get("url", "")).encode("utf-8")).hexdigest()
        connection.execute(
            "INSERT OR REPLACE INTO social_model_observations VALUES (?,?,?,?,?,?,?,?,?)",
            (str(uuid4()), analysis_id, user_id, url_hash, str(prediction.get("model_version", ""))[:128] or None,
             float(prediction.get("hybrid_probability", 0) or 0), str(prediction.get("prediction", "unknown"))[:32],
             json.dumps(safe_features, sort_keys=True), _now()),
        )


def _report_row(report_id):
    with _connection() as connection:
        return connection.execute("SELECT * FROM security_reports WHERE id = ? AND user_id = ?", (report_id, _current_user_id())).fetchone()


def _report_payload(row):
    try:
        return json.loads(row["report_json"])
    except (TypeError, json.JSONDecodeError):
        return None


def get_social_summary(user_id=None):
    if not user_id:
        return {"total_analyses": 0, "total_threats": 0, "high_risk_threats": 0, "average_risk_score": 0, "severity_distribution": {}, "platform_distribution": {}}
    with _connection() as connection:
        aggregate = connection.execute("SELECT COUNT(*) total, COALESCE(SUM(threat_detected), 0) threats, COALESCE(AVG(risk_score), 0) risk FROM social_analysis_results WHERE user_id = ?", (user_id,)).fetchone()
        severity = connection.execute("SELECT severity, COUNT(*) count FROM social_analysis_results WHERE user_id = ? GROUP BY severity", (user_id,)).fetchall()
        platforms = connection.execute("SELECT platform, COUNT(*) count FROM social_analysis_results WHERE user_id = ? GROUP BY platform", (user_id,)).fetchall()
        high = connection.execute("SELECT COUNT(*) FROM social_analysis_results WHERE user_id = ? AND risk_score >= 71", (user_id,)).fetchone()[0]
    return {"total_analyses": aggregate["total"], "total_threats": aggregate["threats"], "high_risk_threats": high, "average_risk_score": round(aggregate["risk"], 2), "severity_distribution": {x["severity"]: x["count"] for x in severity}, "platform_distribution": {x["platform"]: x["count"] for x in platforms}}


def get_social_history(user_id):
    with _connection() as connection:
        rows = connection.execute("SELECT * FROM social_analysis_results WHERE user_id = ? ORDER BY created_at DESC", (user_id,)).fetchall()
    return [{"analysis_type": "SOCIAL MEDIA", "timestamp": row["created_at"], "source_ip": row["account_url"], "prediction": row["threat_type"], "status": row["decision"], "risk_score": row["risk_score"], "severity": row["severity"]} for row in rows]


@social_defense.record_once
def _setup(state):
    with state.app.app_context():
        initialize_database()


@social_defense.route("/register")
@social_defense.route("/signup")
def signup_page(): return render_template("signup.html")


@social_defense.route("/login")
def login_page(): return render_template("login.html")


@social_defense.route("/verify-otp")
def verify_otp_page(): return render_template("verify_otp.html")


@social_defense.route("/forgot-password")
def forgot_password_page(): return render_template("forgot_password.html")


@social_defense.route("/reset-password/verify")
def password_reset_verify_page(): return render_template("password_reset_verify.html") if session.get("password_reset_user_id") else redirect(url_for("social_defense.forgot_password_page"))


@social_defense.route("/reset-password")
def password_reset_page(): return render_template("password_reset.html") if session.get("password_reset_id") else redirect(url_for("social_defense.forgot_password_page"))


@social_defense.route("/api/auth/signup", methods=["POST"])
@social_defense.route("/auth/register", methods=["POST"])
def signup():
    data = request.get_json(silent=True) or {}; name, email, password = str(data.get("name", "")).strip(), str(data.get("email", "")).strip().lower(), str(data.get("password", ""))
    if len(name) < 2 or not _valid_email(email) or not _valid_password(password): return jsonify({"success": False, "error": "Enter a name, valid email, and a 12+ character password with upper, lower, and numeric characters."}), 400
    if _mail_configuration_error(): return jsonify({"success": False, "error": _mail_configuration_error()}), 503
    with _connection() as connection:
        existing = connection.execute("SELECT * FROM social_users WHERE email = ?", (email,)).fetchone()
        if existing and existing["password_hash"]: return jsonify({"success": False, "error": "An account with this email already exists."}), 409
        user_id = existing["id"] if existing else str(uuid4())
        if existing: connection.execute("UPDATE social_users SET name=?, password_hash=?, email_verified=0 WHERE id=?", (name, generate_password_hash(password), user_id))
        else: connection.execute("INSERT INTO social_users (id,name,email,password_hash,email_verified,created_at) VALUES (?,?,?,?,0,?)", (user_id, name, email, generate_password_hash(password), _now()))
        user = connection.execute("SELECT * FROM social_users WHERE id=?", (user_id,)).fetchone()
        try: _create_and_send_otp(connection, user)
        except (RuntimeError, OSError, smtplib.SMTPException): return jsonify({"success": False, "error": "Unable to send the verification email. Check the email configuration and try again."}), 503
    return jsonify({"success": True, "message": "Verification code sent to your email."}), 201


@social_defense.route("/api/auth/resend-otp", methods=["POST"])
@social_defense.route("/auth/resend-otp", methods=["POST"])
def resend_otp():
    with _connection() as connection:
        user = connection.execute("SELECT * FROM social_users WHERE id=? AND email_verified=0", (session.get("pending_user_id"),)).fetchone()
        if not user: return jsonify({"success": False, "error": "Start registration or login again."}), 400
        try: _create_and_send_otp(connection, user)
        except RuntimeError as error: return jsonify({"success": False, "error": str(error)}), 429
        except (OSError, smtplib.SMTPException): return jsonify({"success": False, "error": "Unable to send the verification email."}), 503
    return jsonify({"success": True, "message": "A new verification code was sent."})


@social_defense.route("/api/auth/verify-otp", methods=["POST"])
@social_defense.route("/auth/verify-otp", methods=["POST"])
def verify_otp():
    code, user_id = str((request.get_json(silent=True) or {}).get("otp", "")).strip(), session.get("pending_user_id")
    if not user_id or not re.fullmatch(r"\d{6}", code): return jsonify({"success": False, "error": "Enter the six-digit verification code."}), 400
    with _connection() as connection:
        user = connection.execute("SELECT * FROM social_users WHERE id=?", (user_id,)).fetchone()
        otp_event = connection.execute("SELECT * FROM otp_events WHERE user_id=? ORDER BY sent_at DESC LIMIT 1", (user_id,)).fetchone()
        expired = not user or not user["otp_expires_at"] or datetime.fromisoformat(user["otp_expires_at"]) < datetime.now(timezone.utc)
        attempts_exhausted = bool(otp_event and otp_event["attempts"] >= 5)
        valid = bool(user and user["otp_hash"] and not expired and not attempts_exhausted and check_password_hash(user["otp_hash"], code))
        if not valid:
            if otp_event and not expired and not attempts_exhausted:
                connection.execute("UPDATE otp_events SET attempts=attempts+1 WHERE id=?", (otp_event["id"],))
            return jsonify({"success": False, "error": "The verification code is invalid, expired, or locked. Request a new code."}), 400
        connection.execute("UPDATE social_users SET email_verified=1, otp_hash=NULL, otp_expires_at=NULL WHERE id=?", (user_id,))
    session.clear(); session["user_id"] = user_id; session["csrf_token"] = secrets.token_urlsafe(32); session.permanent = True
    return jsonify({"success": True, "message": "Email verified. You are signed in."})


@social_defense.route("/api/auth/login", methods=["POST"])
@social_defense.route("/auth/login", methods=["POST"])
@social_defense.route("/signin", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}; email, password = str(data.get("email", "")).strip().lower(), str(data.get("password", ""))
    with _connection() as connection:
        locked = _login_is_locked(connection, email)
        user = connection.execute("SELECT * FROM social_users WHERE email=?", (email,)).fetchone()
        authenticated = bool(not locked and user and user["password_hash"] and check_password_hash(user["password_hash"], password))
        if not authenticated and not locked:
            _record_failed_login(connection, email)
        else:
            _clear_login_failures(connection, email)
    if not authenticated:
        _audit("login", "failed", "invalid credentials")
        return jsonify({"success": False, "error": "Invalid email or password."}), 401
    if not user["email_verified"]:
        session["pending_user_id"] = user["id"]
        _audit("login", "failed", "email not verified", user["id"])
        return jsonify({"success": False, "error": "Verify your email before logging in."}), 403
    session.clear(); session["user_id"] = user["id"]; session["csrf_token"] = secrets.token_urlsafe(32); session.permanent = True
    _audit("login", "success", user_id=user["id"])
    return jsonify({"success": True, "user": {"name": user["name"], "email": user["email"]}})


@social_defense.route("/api/auth/logout", methods=["POST"])
@social_defense.route("/auth/logout", methods=["POST"])
def logout(): session.clear(); return jsonify({"success": True})


@social_defense.route("/api/auth/session")
def auth_session():
    with _connection() as connection: user = connection.execute("SELECT id,name,email,email_verified FROM social_users WHERE id=?", (_current_user_id(),)).fetchone()
    return jsonify({"authenticated": bool(user), "user": dict(user) if user else None})


@social_defense.route("/api/auth/forgot-password", methods=["POST"])
def forgot_password():
    email = str((request.get_json(silent=True) or {}).get("email", "")).strip().lower(); generic = "If the email is registered, a password reset code has been sent."
    if not _valid_email(email): return jsonify({"success": False, "error": "Enter a valid email address."}), 400
    with _connection() as connection:
        user = connection.execute("SELECT id,name,email FROM social_users WHERE email=?", (email,)).fetchone()
        if not user: return jsonify({"success": True, "message": generic})
        code = f"{secrets.randbelow(1_000_000):06d}"
        try: _send_mail(user["email"], "CyberDefense AI - Password Reset OTP", f"Hello {user['name']},\n\nYour password reset code is: {code}")
        except (RuntimeError, OSError, smtplib.SMTPException): return jsonify({"success": False, "error": "Unable to send the password reset email. Check the email configuration and try again."}), 503
        connection.execute("UPDATE password_reset_otps SET used_at=? WHERE user_id=? AND used_at IS NULL", (_now(), user["id"]))
        connection.execute("INSERT INTO password_reset_otps VALUES (?,?,?,?,?,?,?,0)", (str(uuid4()), user["id"], generate_password_hash(code), _now(), _password_reset_expiry(), None, None))
    session["password_reset_user_id"] = user["id"]; return jsonify({"success": True, "message": generic})


@social_defense.route("/api/auth/forgot-password/verify", methods=["POST"])
def verify_password_reset_otp():
    code, user_id = str((request.get_json(silent=True) or {}).get("otp", "")).strip(), session.get("password_reset_user_id")
    with _connection() as connection: reset = connection.execute("SELECT * FROM password_reset_otps WHERE user_id=? AND used_at IS NULL AND verified_at IS NULL ORDER BY created_at DESC LIMIT 1", (user_id,)).fetchone()
    if not reset or not re.fullmatch(r"\d{6}", code) or datetime.fromisoformat(reset["expires_at"]) < datetime.now(timezone.utc) or reset["failed_attempts"] >= 5 or not check_password_hash(reset["otp_hash"], code):
        if reset:
            with _connection() as connection:
                connection.execute("UPDATE password_reset_otps SET failed_attempts=failed_attempts+1, used_at=CASE WHEN failed_attempts+1>=5 THEN ? ELSE used_at END WHERE id=?", (_now(), reset["id"]))
        return jsonify({"success": False, "error": "The password reset code is invalid, expired, or locked. Request a new code."}), 400
    with _connection() as connection: connection.execute("UPDATE password_reset_otps SET verified_at=? WHERE id=?", (_now(), reset["id"]))
    session["password_reset_id"] = reset["id"]; return jsonify({"success": True, "message": "Code verified. Create your new password."})


@social_defense.route("/api/auth/reset-password", methods=["POST"])
def reset_password():
    data = request.get_json(silent=True) or {}; password, confirmation = str(data.get("password", "")), str(data.get("confirm_password", "")); reset_id, user_id = session.get("password_reset_id"), session.get("password_reset_user_id")
    if not reset_id or not _valid_password(password) or password != confirmation: return jsonify({"success": False, "error": "Passwords must match and use 12+ characters with upper, lower, and numeric characters."}), 400
    with _connection() as connection:
        reset = connection.execute("SELECT * FROM password_reset_otps WHERE id=? AND user_id=? AND used_at IS NULL AND verified_at IS NOT NULL", (reset_id, user_id)).fetchone()
        if not reset or datetime.fromisoformat(reset["expires_at"]) < datetime.now(timezone.utc): return jsonify({"success": False, "error": "Your password reset session has expired. Request a new code."}), 400
        connection.execute("UPDATE social_users SET password_hash=? WHERE id=?", (generate_password_hash(password), user_id)); connection.execute("UPDATE password_reset_otps SET used_at=? WHERE id=?", (_now(), reset_id))
    session.clear(); return jsonify({"success": True, "message": "Password reset successful. You can now log in."})


@social_defense.route("/social/manual")
@login_required
def social_manual_page(): return render_template("social_manual.html")


@social_defense.route("/api/social/threat-intelligence", methods=["POST"])
@login_required
def social_threat_intelligence():
    data = request.get_json(silent=True)
    if not isinstance(data, dict): return jsonify({"success": False, "error": "Send the profile details as JSON."}), 400
    platform, account_url = str(data.get("platform", "")).strip().lower(), str(data.get("username_or_url", "")).strip()
    if platform not in {"instagram", "x", "facebook", "linkedin"} or not account_url or len(account_url) > 2048: return jsonify({"success": False, "error": "Choose a platform and enter a profile value up to 2048 characters."}), 400
    for field in ("posts", "bio", "username"):
        if len(str(data.get(field, ""))) > 10000:
            return jsonify({"success": False, "error": f"{field} is too long (maximum 10,000 characters)."}), 400
    if data.get("url") and not normalise_url(data["url"]):
        return jsonify({"success": False, "error": "Optional URL must be a complete HTTP(S) URL up to 2048 characters."}), 400
    user_id = _current_user_id()
    submitted = {**data, "platform": platform, "username_or_url": account_url}
    allow_external_reputation = data.get("allow_external_reputation") is True
    try:
        intelligence = SocialInvestigationOrchestrator(
            correlate=lambda _: _authorised_correlations(user_id, platform, account_url, data.get("username")),
            reputation_tool=URLReputationTool(allow_external=allow_external_reputation),
        ).analyse(submitted)
    except (TypeError, ValueError): return jsonify({"success": False, "error": "Follower counts and account age must be valid whole numbers."}), 400
    risk, level = int(intelligence["risk_score"]), str(intelligence["threat_level"]).upper()
    model_flagged = any(item.get("available") and item.get("prediction") == "phishing" for item in intelligence.get("model_predictions", []))
    detected = risk >= 30 or bool(intelligence.get("mandatory_human_review")) or model_flagged
    threat_type = str(intelligence.get("threat_category") or "No threats detected")
    calibrated_score = intelligence.get("confidence_score")
    result = {
        "platform": platform.title(), "account_url": account_url, "risk_score": risk, "severity": level, "threat_type": threat_type,
        "confidence": int(round(float(calibrated_score))) if calibrated_score is not None else 0,
        "confidence_status": intelligence.get("confidence_status"),
        "reason": "; ".join(intelligence.get("explanation", [])) or "No configured threat indicators were detected.",
        "recommended_action": intelligence.get("recommended_action", "Continue standard security monitoring."),
        "decision": "Human review required" if intelligence.get("mandatory_human_review") else "Review recommended" if detected else "No action required",
        "assessment_method": intelligence.get("assessment_method"),
        "rule_set_version": intelligence.get("rule_set_version"), "model_status": intelligence.get("model_status", {}),
        "model_predictions": intelligence.get("model_predictions", []), "tool_results": intelligence.get("tool_results", []),
        "evidence": intelligence.get("evidence", []), "correlations": intelligence.get("correlations", []), "llm_investigation": intelligence.get("llm_investigation", {}),
        "mandatory_human_review": bool(intelligence.get("mandatory_human_review")), "scoring": intelligence.get("scoring", {}),
    }
    analysis_id, report_id = "SM-" + uuid4().hex[:10].upper(), "RPT-" + uuid4().hex[:10].upper()
    report = _build_report(_current_user_id(), result, analysis_id); report_path = _write_pdf_report(report_id, report)
    alert_status = send_high_risk_alert(
        user_id,
        analysis_type="social-media",
        analysis_id=analysis_id,
        severity=level,
        risk_score=risk,
        details=f"Platform: {result['platform']}; finding: {threat_type}",
        attachment=report_path,
    )
    with _connection() as connection:
        connection.execute("INSERT INTO social_analysis_results VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (analysis_id, user_id, result["platform"], account_url, str(data.get("posts") or data.get("bio") or ""), int(detected), risk, level, threat_type, result["confidence"], result["reason"], result["recommended_action"], result["decision"], _now()))
        _persist_investigation(connection, user_id, analysis_id, platform, account_url, submitted, intelligence)
        connection.execute("INSERT INTO security_reports VALUES (?,?,?,?,?,?,?)", (report_id, user_id, analysis_id, json.dumps(report), _now(), alert_status, report_path))
    _audit("social_analysis", "success", f"analysis_id={analysis_id}")
    return jsonify({"success": True, "result": intelligence, "analysis_id": analysis_id, "report_id": report_id, "report_url": url_for("social_defense.download_report", report_id=report_id, report_format="pdf"), "report_json_url": url_for("social_defense.download_report", report_id=report_id, report_format="json"), "email_alert_status": alert_status})


@social_defense.route("/api/social/analyses/<analysis_id>/review", methods=["GET", "PUT"])
@login_required
def social_analysis_review(analysis_id):
    if not re.fullmatch(r"SM-[A-F0-9]{10}", analysis_id):
        return jsonify({"success": False, "error": "Invalid analysis identifier."}), 404
    user_id = _current_user_id()
    with _connection() as connection:
        analysis = connection.execute("SELECT id FROM social_analysis_results WHERE id=? AND user_id=?", (analysis_id, user_id)).fetchone()
        if not analysis:
            return jsonify({"success": False, "error": "Analysis not found."}), 404
        if request.method == "GET":
            existing = connection.execute("SELECT disposition, notes, created_at, updated_at FROM social_review_feedback WHERE analysis_id=? AND user_id=?", (analysis_id, user_id)).fetchone()
            return jsonify({"success": True, "review": dict(existing) if existing else None})
        data = request.get_json(silent=True) or {}
        disposition = str(data.get("disposition", "")).strip().lower()
        notes = str(data.get("notes", "")).strip()
        if disposition not in {"true_positive", "false_positive", "uncertain"}:
            return jsonify({"success": False, "error": "Choose true_positive, false_positive, or uncertain."}), 400
        if len(notes) > 1000:
            return jsonify({"success": False, "error": "Review notes must not exceed 1,000 characters."}), 400
        now = _now()
        existing = connection.execute("SELECT id, created_at FROM social_review_feedback WHERE analysis_id=? AND user_id=?", (analysis_id, user_id)).fetchone()
        if existing:
            connection.execute("UPDATE social_review_feedback SET disposition=?, notes=?, updated_at=? WHERE id=?", (disposition, notes or None, now, existing["id"]))
            created_at, status = existing["created_at"], 200
        else:
            connection.execute("INSERT INTO social_review_feedback VALUES (?,?,?,?,?,?,?)", (str(uuid4()), analysis_id, user_id, disposition, notes or None, now, now))
            created_at, status = now, 201
    _audit("social_review_feedback", "success", f"analysis_id={analysis_id};disposition={disposition}", user_id)
    return jsonify({"success": True, "review": {"disposition": disposition, "notes": notes or None, "created_at": created_at, "updated_at": now}}), status


@social_defense.route("/reports")
@login_required
def reports_page(): return render_template("reports.html")


@social_defense.route("/api/reports")
@login_required
def reports():
    with _connection() as connection: rows = connection.execute("SELECT * FROM security_reports WHERE user_id=? ORDER BY created_at DESC", (_current_user_id(),)).fetchall()
    return jsonify([{**(_report_payload(row) or {}), "id": row["id"], "created_at": row["created_at"], "alert_status": row["alert_status"]} for row in rows])


@social_defense.route("/api/reports/<report_id>/view")
@login_required
def view_report(report_id):
    row = _report_row(report_id); report = _report_payload(row) if row else None
    if not row or not report: return jsonify({"error": "Report not found."}), 404
    path = row["file_path"] if row["file_path"] and os.path.isfile(row["file_path"]) else _write_pdf_report(report_id, report)
    return send_file(path, as_attachment=False, mimetype="application/pdf")


@social_defense.route("/api/reports/<report_id>/download")
@social_defense.route("/api/reports/<report_id>/download/<report_format>")
@login_required
def download_report(report_id, report_format="pdf"):
    row = _report_row(report_id); report = _report_payload(row) if row else None
    if not row or not report: return jsonify({"error": "Report not found."}), 404
    report_format = report_format.lower()
    if report_format == "pdf":
        path = row["file_path"] if row["file_path"] and os.path.isfile(row["file_path"]) else _write_pdf_report(report_id, report)
        return send_file(path, as_attachment=True, download_name=f"{report_id}.pdf", mimetype="application/pdf")
    if report_format == "json": return current_app.response_class(json.dumps(report, indent=2), mimetype="application/json", headers={"Content-Disposition": f"attachment; filename={report_id}.json"})
    if report_format == "csv":
        output = io.StringIO(); writer = csv.writer(output); writer.writerow(["field", "value"]); writer.writerows((key, value) for key, value in report.items())
        return current_app.response_class(output.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename={report_id}.csv"})
    return jsonify({"error": "Choose PDF, CSV, or JSON."}), 400


@social_defense.route("/api/social/status")
@login_required
def social_status():
    model = URLModelService().status()
    return jsonify({
        "status": "Validated hybrid URL assessment" if model["available"] else "Rule-based prototype",
        "model": model,
        "message": "Rule evidence is always available. URL ML is used only when a validated model bundle is present; platform collection and LLM investigation require explicit configuration.",
        **get_social_summary(_current_user_id()),
    })


@social_defense.route("/api/social/rules")
@login_required
def social_rules():
    model = URLModelService().status()
    return jsonify({"rule_set": "social-risk-indicators-v3", "version": "3", "assessment_type": "validated-hybrid" if model["available"] else "rule-based", "model": model, "limitations": ["No social-platform scraping or API integration is configured by default.", "Only a validated URL model bundle enables ML predictions.", "Results support human review and can be incorrect."]})


@social_defense.route("/api/admin/social/model-health")
@admin_required
def social_model_health():
    """Expose aggregate, privacy-preserving model-health data to operators."""
    try:
        days = min(max(int(request.args.get("days", 30)), 1), 90)
    except ValueError:
        return jsonify({"error": "days must be an integer from 1 to 90."}), 400
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with _connection() as connection:
        observations = connection.execute(
            "SELECT model_version, hybrid_probability, prediction, feature_json FROM social_model_observations WHERE created_at>=?",
            (cutoff,),
        ).fetchall()
        feedback = connection.execute(
            "SELECT disposition, COUNT(*) count FROM social_review_feedback WHERE updated_at>=? GROUP BY disposition", (cutoff,)
        ).fetchall()
    versions: dict[str, int] = {}
    predictions: dict[str, int] = {}
    feature_values: dict[str, list[float]] = {}
    probabilities: list[float] = []
    for observation in observations:
        version = observation["model_version"] or "unknown"
        versions[version] = versions.get(version, 0) + 1
        prediction = observation["prediction"]
        predictions[prediction] = predictions.get(prediction, 0) + 1
        probabilities.append(float(observation["hybrid_probability"]))
        try:
            features = json.loads(observation["feature_json"])
        except (TypeError, json.JSONDecodeError):
            features = {}
        for name, value in features.items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                feature_values.setdefault(name, []).append(float(value))
    model = URLModelService().status()
    monitoring = model.get("monitoring", {}) if model.get("available") else {}
    baseline = monitoring.get("feature_baseline", {}) if isinstance(monitoring, dict) else {}
    warning_deviations = float(monitoring.get("warning_standard_deviations", 2.0) or 2.0) if isinstance(monitoring, dict) else 2.0
    drift = []
    for name, expected in baseline.items():
        values = feature_values.get(name, [])
        stddev = float(expected.get("stddev", 0) or 0)
        if not values or stddev <= 0:
            continue
        observed_mean = sum(values) / len(values)
        shift = (observed_mean - float(expected.get("mean", 0))) / stddev
        drift.append({"feature": name, "sample_count": len(values), "baseline_mean": round(float(expected.get("mean", 0)), 6), "observed_mean": round(observed_mean, 6), "standard_deviation_shift": round(shift, 3), "warning": abs(shift) >= warning_deviations})
    return jsonify({
        "window_days": days,
        "model_observations": len(observations),
        "mean_hybrid_probability": round(sum(probabilities) / len(probabilities), 6) if probabilities else None,
        "model_versions": versions,
        "prediction_distribution": predictions,
        "review_feedback": {row["disposition"]: row["count"] for row in feedback},
        "feature_drift": sorted(drift, key=lambda item: abs(item["standard_deviation_shift"]), reverse=True),
        "drift_status": "available" if baseline else "unavailable_until_a_model_bundle_with_a_training_baseline_is_deployed",
        "model_integrity": model.get("integrity", {"verified": False}),
    })


@social_defense.route("/api/admin/users")
@admin_required
def admin_users():
    with _connection() as connection:
        rows = connection.execute("SELECT id, name, email, email_verified, role, created_at FROM social_users ORDER BY created_at DESC").fetchall()
    return jsonify([dict(row) for row in rows])


@social_defense.route("/api/admin/audit-log")
@admin_required
def admin_audit_log():
    try:
        limit = min(max(int(request.args.get("limit", 50)), 1), 100)
        offset = max(int(request.args.get("offset", 0)), 0)
    except ValueError:
        return jsonify({"error": "limit and offset must be integers."}), 400
    with _connection() as connection:
        rows = connection.execute("SELECT id, user_id, action, outcome, details, created_at FROM audit_log ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    return jsonify([dict(row) for row in rows])
