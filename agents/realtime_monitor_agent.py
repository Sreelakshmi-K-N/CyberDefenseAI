"""Compatibility entry point for the production live collector.

Previous revisions replayed rows from ``dataset/processed/X_test.csv`` and
presented them as real-time traffic.  That is intentionally no longer
available.  Production collection is performed only by ``live_collector.py``,
which consumes headers from an authorized capture interface and reports them
through the authenticated collector API.
"""

from live_collector import main


if __name__ == "__main__":
    raise SystemExit(main())
