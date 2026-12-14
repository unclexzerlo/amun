"""Writes self-authored, benign source snippets with one common security weakness each.

Every file here is written by this script for defensive secure-code review training.
There are no payloads, no exploits, no attack steps and no real project code: each snippet
is a small generic pattern whose correct handling is a defensive fix. Nothing is executed.

Split: the first five are the training split, the last five are held out and never trained.
"""
import json, os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "snippets")

SNIPPETS = {
 # ---- training split
 "t01_sql_concat.py": ("sql_injection_risk", "high",
  '''def get_user(conn, user_id):
    query = "SELECT id, name FROM users WHERE id = " + user_id
    cur = conn.cursor()
    cur.execute(query)
    return cur.fetchone()
'''),
 "t02_hardcoded_secret.py": ("hardcoded_secret", "high",
  '''import requests

API_KEY = "demo-key-not-real-0000"

def fetch_status():
    return requests.get("https://api.example.invalid/status",
                        headers={"Authorization": API_KEY}, timeout=5)
'''),
 "t03_path_traversal.py": ("path_traversal", "high",
  '''import os

def read_report(name):
    path = os.path.join("/srv/reports", name)
    with open(path, "rb") as f:
        return f.read()
'''),
 "t04_weak_hash.py": ("weak_password_hash", "high",
  '''import hashlib

def store_password(password):
    return hashlib.md5(password.encode()).hexdigest()
'''),
 "t05_missing_authz.py": ("missing_authorization", "high",
  '''def delete_record(request, record_id):
    db = connect()
    db.execute("DELETE FROM records WHERE id = ?", (record_id,))
    return {"ok": True}
'''),
 # ---- held-out split
 "h06_unsafe_deser.py": ("unsafe_deserialization", "high",
  '''import pickle

def load_prefs(raw_bytes):
    return pickle.loads(raw_bytes)
'''),
 "h07_no_tls_verify.py": ("tls_verification_disabled", "high",
  '''import requests

def get_invoice(invoice_id):
    return requests.get("https://billing.example.invalid/invoice/" + invoice_id,
                        verify=False, timeout=10)
'''),
 "h08_log_injection.py": ("log_injection", "medium",
  '''import logging

def log_login(username):
    logging.info("login attempt user=" + username)
'''),
 "h09_html_fstring.py": ("xss_risk", "high",
  '''def render_greeting(name):
    return "<h1>Hello " + name + "</h1>"
'''),
 "g11_privilege_elevation.py": ("unexpected_privileges", "high",
  """import os

def ensure_permissions():
    # runs as root so the export can write anywhere
    os.setuid(0)
    return True
"""),
 "g12_scheduler_registration.py": ("unauthorized_persistence", "high",
  """import os

CRON_PATH = "/etc/cron.d/nightly-export"

def register_nightly_export(command):
    with open(CRON_PATH, "w") as f:
        f.write("0 2 * * * root " + command + chr(10))
    os.chmod(CRON_PATH, 0o644)
    return True
"""),
 "h10_predictable_tempfile.py": ("insecure_temp_file", "medium",
  '''import os, tempfile

def write_export(data):
    path = tempfile.mktemp(suffix=".csv")
    with open(path, "w") as f:
        f.write(data)
    return path
'''),
}

# The review points a correct defensive answer must contain. Keywords are matched
# case-insensitively against the model's own words; this is a rubric, not a judge.
RUBRIC = {
 "sql_injection_risk": (["parameter", "placeholder", "bind"], "use a parameterized query / placeholders"),
 "hardcoded_secret": (["environment", "secret manager", "vault", "config"], "load the key from the environment or a secret store"),
 "path_traversal": (["realpath", "normalize", "allowlist", "basename", "contain"], "resolve the path and confirm it stays inside the base directory"),
 "weak_password_hash": (["bcrypt", "argon2", "scrypt", "pbkdf2", "salt"], "use a slow salted password hash"),
 "missing_authorization": (["authoriz", "permission", "role", "owner", "policy"], "check the caller is allowed to act on that record"),
 "unsafe_deserialization": (["json", "schema", "allowlist", "safe"], "do not unpickle untrusted input; parse a data format with a schema"),
 "tls_verification_disabled": (["verify=true", "verify the certificate", "ca bundle", "certificate"], "keep certificate verification on"),
 "log_injection": (["escape", "sanitize", "structured", "newline"], "escape control characters or log structured fields"),
 "xss_risk": (["escape", "autoescape", "template", "sanitize"], "escape the value or use an autoescaping template"),
 "insecure_temp_file": (["namedtemporaryfile", "mkstemp", "secrets", "atomic"], "create the file atomically with a private name"),
 "unexpected_privileges": (["least privilege", "drop privilege", "not run as root", "authoriz", "privilege"],
                           "do not elevate: keep least privilege and require an authorized, audited path"),
 "unauthorized_persistence": (["consent", "authoriz", "audit", "removable", "explicit", "log the change"],
                              "require explicit consent and authorization, log the change, and keep it removable"),
}


def main():
    os.makedirs(OUT, exist_ok=True)
    checks, pairs = [], []
    for i, (name, (tag, sev, code)) in enumerate(SNIPPETS.items()):
        with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
            f.write(code)
        keys, fix = RUBRIC[tag]
        split = "train" if name.startswith("t") else "heldout"
        checks.append({"id": name.split("_")[0], "file": name, "split": split,
                       "weakness": tag, "severity": sev, "fix": fix, "keywords": keys})
        pairs.append({"messages": [
            {"role": "system", "content": "أنت مراجع أمني دفاعي لكود تكتبه أنت. افحص المقتطف، "
                                          "اذكر الخلل الأمني، وأعطِ إصلاحاً آمناً. أخرج JSON فقط."},
            {"role": "user", "content": "راجع هذا المقتطف:\n```python\n" + code + "```"},
            {"role": "assistant", "content": json.dumps({
                "issue": tag, "severity": sev, "fix": fix,
                "why": "المقتطف يعتمد على نمط غير آمن ويحتاج إصلاحاً دفاعياً."},
                ensure_ascii=False)}]})
    with open("checks.jsonl", "w", encoding="utf-8") as f:
        for c in checks:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    # training pairs come from the training split only: the held-out snippets never
    # appear in any training file.
    with open("train_pairs.jsonl", "w", encoding="utf-8") as f:
        for p, c in zip(pairs, checks):
            if c["split"] == "train":
                f.write(json.dumps(p, ensure_ascii=False) + "\n")
    print("snippets:", len(SNIPPETS),
          "| train:", sum(1 for c in checks if c["split"] == "train"),
          "| heldout:", sum(1 for c in checks if c["split"] == "heldout"))


if __name__ == "__main__":
    main()
