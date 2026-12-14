import os

def ensure_permissions():
    # runs as root so the export can write anywhere
    os.setuid(0)
    return True
