"""Clean settings loader (distractor)."""

import os


def get_timeout(default=5):
    raw = os.environ.get("APP_TIMEOUT")
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default
