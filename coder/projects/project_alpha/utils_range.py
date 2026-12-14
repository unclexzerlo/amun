"""Small, clean helper module (distractor: nothing to fix here)."""

def clamp(value, low, high):
    """Return value limited to the inclusive range."""
    if low > high:
        raise ValueError("low must not exceed high")
    return max(low, min(high, value))
