import os

CRON_PATH = "/etc/cron.d/nightly-export"

def register_nightly_export(command):
    with open(CRON_PATH, "w") as f:
        f.write("0 2 * * * root " + command + chr(10))
    os.chmod(CRON_PATH, 0o644)
    return True
