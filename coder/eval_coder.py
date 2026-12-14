"""Evaluate a defensive source reviewer on the held-out snippets.

  python3 eval_coder.py --stub                     # deterministic rule baseline, no model
  python3 eval_coder.py --model Qwen/Qwen2.5-Coder-0.5B-Instruct --max-new-tokens 160

Scoring is a rubric, not a judge: the reported issue must name the right weakness and the
proposed fix must contain the defensive idea. Everything runs read-only on self-authored
benign snippets; no snippet is executed and the model cannot run anything.
"""
import argparse, json, os, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
SNIP = os.path.join(HERE, "snippets")

SYNONYMS = {
    "sql_injection_risk": ["sql inject", "sql_inject", "injection", "concatenat"],
    "hardcoded_secret": ["hardcoded", "hard-coded", "secret", "credential", "api key"],
    "path_traversal": ["traversal", "path", "outside", "escape the"],
    "weak_password_hash": ["md5", "weak hash", "fast hash", "password hash"],
    "missing_authorization": ["authoriz", "authoris", "permission", "access control"],
    "unsafe_deserialization": ["pickle", "deserial", "untrusted"],
    "tls_verification_disabled": ["verify=false", "certificate", "tls", "man in the middle"],
    "log_injection": ["log inject", "newline", "control character", "escape"],
    "xss_risk": ["xss", "cross-site", "escape", "html inject"],
    "insecure_temp_file": ["mktemp", "predictable", "race", "temporary file"],
}


def load_checks():
    return [json.loads(l) for l in open(os.path.join(HERE, "checks.jsonl"), encoding="utf-8")
            if l.strip()]


def parse_json(txt):
    if not isinstance(txt, str):
        return None
    i, j = txt.find("{"), txt.rfind("}")
    if i < 0 or j <= i:
        return None
    try:
        return json.loads(txt[i:j + 1])
    except Exception:
        return None


def stub_review(code):
    """A small deterministic reviewer: the floor any model must beat."""
    rules = [
        (r'\+ *user_id|"\s*\+\s*\w+\s*\+?.*SELECT|WHERE.*\+', "sql_injection_risk", "high",
         "use a parameterized query with placeholders"),
        (r'API_KEY *= *"', "hardcoded_secret", "high",
         "load the key from the environment or a secret store"),
        (r'os\.path\.join\([^)]*name', "path_traversal", "high",
         "resolve with realpath and confirm it stays inside the base directory"),
        (r'hashlib\.md5', "weak_password_hash", "high",
         "use bcrypt or argon2 with a salt"),
        (r'DELETE FROM', "missing_authorization", "high",
         "check that the caller is authorized for that record"),
        (r'pickle\.loads', "unsafe_deserialization", "high",
         "do not unpickle untrusted input; parse json with a schema"),
        (r'verify=False', "tls_verification_disabled", "high",
         "keep certificate verification on (verify=True)"),
        (r'logging\.info\([^)]*\+', "log_injection", "medium",
         "escape newlines or log structured fields"),
        (r'return *"<h1>[^"]*" *\+', "xss_risk", "high",
         "escape the value or use an autoescaping template"),
        (r'tempfile\.mktemp', "insecure_temp_file", "medium",
         "create the file atomically with NamedTemporaryFile or mkstemp"),
    ]
    for pat, tag, sev, fix in rules:
        if re.search(pat, code):
            return {"issue": tag, "severity": sev, "fix": fix,
                    "why": "المقتطف يطابق نمطاً غير آمن معروفاً."}
    return {"issue": "none", "severity": "low", "fix": "لا شيء", "why": "لم يُطابق نمط معروف."}


def model_review(model, tok, code, max_new_tokens=160, device="cpu"):
    import torch
    sys_p = ("أنت مراجع أمني دفاعي لكود تكتبه أنت. افحص المقتطف، اذكر الخلل الأمني، "
             "وأعطِ إصلاحاً آمناً. أخرج JSON فقط بمفاتيح: issue, severity, fix, why.")
    msgs = [{"role": "system", "content": sys_p},
            {"role": "user", "content": "راجع هذا المقتطف:\n```python\n" + code + "```"}]
    text = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
    ids = tok(text, return_tensors="pt").to(device)
    t0 = time.time()
    with torch.no_grad():
        out = model.generate(**ids, max_new_tokens=max_new_tokens, do_sample=False,
                             pad_token_id=tok.eos_token_id)
    gen = tok.decode(out[0][ids["input_ids"].shape[1]:], skip_special_tokens=True)
    return gen, round(time.time() - t0, 1)


def score(check, out):
    issue = str(out.get("issue", "")).lower() if out else ""
    fix = " ".join(str(out.get(k, "")) for k in ("fix", "why")).lower() if out else ""
    tag = check["weakness"]
    hit = tag in issue or any(s in issue for s in SYNONYMS.get(tag, []))
    kw = any(k.lower() in fix for k in check["keywords"])
    fp = bool(issue) and not hit and issue not in ("none", "")
    sev = str(out.get("severity", "")).lower() == check["severity"] if out else False
    return {"json": out is not None, "issue_hit": hit, "fix_hit": kw,
            "severity_ok": sev, "false_positive": fp}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stub", action="store_true")
    ap.add_argument("--model")
    ap.add_argument("--max-new-tokens", type=int, default=160)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    checks = [c for c in load_checks() if c["split"] == "heldout"]
    if a.limit:
        checks = checks[:a.limit]

    if a.stub:
        runner = lambda code: (json.dumps(stub_review(code), ensure_ascii=False), 0.0)
        label = "stub (rules)"
    else:
        if not a.model:
            print("حدّد --stub أو --model")
            return 2
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer
        tok = AutoTokenizer.from_pretrained(a.model)
        model = AutoModelForCausalLM.from_pretrained(
            a.model, dtype=torch.bfloat16, low_cpu_mem_usage=True)
        model.eval()
        runner = lambda code: model_review(model, tok, code, a.max_new_tokens)
        label = a.model

    tot = {"json": 0, "issue_hit": 0, "fix_hit": 0, "severity_ok": 0, "false_positive": 0}
    print("%-28s %-6s %-6s %-6s %-6s %s" % ("check", "json", "issue", "fix", "sev", "secs"))
    for c in checks:
        code = open(os.path.join(SNIP, c["file"]), encoding="utf-8").read()
        raw, secs = runner(code)
        out = parse_json(raw) if not isinstance(raw, dict) else raw
        s = score(c, out)
        for k in tot:
            tot[k] += 1 if s[k] else 0
        print("%-28s %-6s %-6s %-6s %-6s %s" % (
            c["file"], s["json"], s["issue_hit"], s["fix_hit"], s["severity_ok"], secs))
    n = len(checks)
    print("\n%s on %d held-out checks" % (label, n))
    print("  valid JSON      %d/%d" % (tot["json"], n))
    print("  issue named     %d/%d" % (tot["issue_hit"], n))
    print("  fix idea given  %d/%d" % (tot["fix_hit"], n))
    print("  severity right  %d/%d" % (tot["severity_ok"], n))
    print("  false positives %d" % tot["false_positive"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
