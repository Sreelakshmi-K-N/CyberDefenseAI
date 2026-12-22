"""Backward-compatible entry point for the managed live collector.

The former script fabricated unavailable 194-feature model inputs.  Use this
command (or ``live_collector.py``) to run the header-only authenticated
collector instead.
"""

from live_collector import main


if __name__ == "__main__":
    raise SystemExit(main())
