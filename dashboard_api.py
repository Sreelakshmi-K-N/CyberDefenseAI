"""Retired legacy entry point.

This module deliberately exposes no Flask application or result-file endpoint.
Run ``python app.py`` (development) or serve ``app:app`` with a WSGI server.
"""
if __name__ == "__main__":
    raise SystemExit("dashboard_api.py is retired. Use python app.py instead.")
