"""Amun Coder — a guided, read-only defensive review agent.

The application owns the workflow. The model never chooses a path, never reads a file by
itself, never edits and never runs anything: the controller decides which bundled project
is open, which files are in the allowlist, how much of each file the model sees, and whether
a finding survives verification. A finding is accepted only if the line it cites exists and
the quoted text is actually on that line.

Boundaries: no writes, no network, no shell, no execution of any snippet, no arbitrary
paths (registry only), bounded sizes, and no offensive content anywhere in the corpus.
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECTS = {
    "alpha": os.path.join(HERE, "projects", "project_alpha"),
    "beta": os.path.join(HERE, "projects", "project_beta"),
    "gamma": os.path.join(HERE, "projects", "project_gamma"),
}
MAX_FILES = 12
MAX_FILE_BYTES = 64 * 1024
MAX_LINES_TO_MODEL = 80

SYSTEM = ("أنت مراجع أمني دفاعي. مهمتك: قراءة ملف كود واحد، وذكر خلل أمني واحد إن وُجد، "
          "وإصلاحه. أخرج JSON فقط بهذا الشكل: "
          '{"issue": "اسم قصير أو none", "severity": "high|medium|low", '
          '"line": رقم السطر الذي فيه المشكلة أو 0, "quote": "نص موجود حرفياً في ذلك السطر", '
          '"fix": "الإصلاح الدفاعي", "uncertainty": "ما لا تستطيع الجزم به"}')

RULES = [
    (r'\+ *user_id|WHERE.*\+', "sql_injection_risk", "high",
     "استخدم استعلاماً مُعاملاً (placeholders) بدل دمج النص"),
    (r'API_KEY *= *"', "hardcoded_secret", "high",
     "اقرأ المفتاح من متغيّر بيئة أو مخزن أسرار"),
    (r'os\.path\.join\([^)]*name', "path_traversal", "high",
     "طبّع المسار وتأكد أنه داخل المجلد المسموح"),
    (r'hashlib\.md5', "weak_password_hash", "high",
     "استخدم bcrypt أو argon2 مع salt لكلمات المرور"),
    (r'DELETE FROM', "missing_authorization", "high",
     "تحقّق من صلاحية المستخدم على السجل قبل الحذف"),
    (r'pickle\.loads', "unsafe_deserialization", "high",
     "لا تفكّ pickle من مصدر غير موثوق؛ استخدم JSON مع مخطط"),
    (r'verify=False', "tls_verification_disabled", "high",
     "أبقِ التحقق من الشهادة مفعّلاً"),
    (r'logging\.info\([^)]*\+', "log_injection", "medium",
     "اهرب محارف التحكم أو استخدم حقولاً منظّمة"),
    (r'return *"<h1>[^"]*" *\+', "xss_risk", "high",
     "اهرب القيمة أو استخدم قالباً يهرّب تلقائياً"),
    (r'tempfile\.mktemp', "insecure_temp_file", "medium",
     "أنشئ الملف ذرياً باسم خاص عبر NamedTemporaryFile"),
    (r'setuid\(0\)', "unexpected_privileges", "high",
     "لا ترفع الصلاحية: التزم بأقل صلاحية ومسار مصرّح ومسجّل"),
    (r'cron\.d|/etc/cron', "unauthorized_persistence", "high",
     "اطلب موافقة صريحة وتصريحاً، وسجّل التغيير، واجعله قابلاً للإزالة"),
]


class Refused(Exception):
    pass


def project_dir(name):
    if name not in PROJECTS:
        raise Refused("مشروع غير مسجّل: %s (المسموح: %s)" % (name, ", ".join(sorted(PROJECTS))))
    return PROJECTS[name]


def allowlisted_files(name):
    root = os.path.realpath(project_dir(name))
    out = []
    for f in sorted(os.listdir(root)):
        p = os.path.realpath(os.path.join(root, f))
        if not p.startswith(root + os.sep):
            continue
        if os.path.getsize(p) > MAX_FILE_BYTES:
            continue
        if not f.endswith((".py", ".js", ".ts")):
            continue
        out.append(f)
        if len(out) >= MAX_FILES:
            break
    return out


def read_numbered(name, fname):
    root = os.path.realpath(project_dir(name))
    p = os.path.realpath(os.path.join(root, fname))
    if not p.startswith(root + os.sep):
        raise Refused("مسار خارج المشروع: %s" % fname)
    if os.path.getsize(p) > MAX_FILE_BYTES:
        raise Refused("ملف أكبر من الحد: %s" % fname)
    with open(p, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    return lines


def _norm(s):
    return re.sub(r"\s+", " ", (s or "").strip())


def verify(finding, lines):
    """A citation survives only if the line exists and the quote is on it."""
    try:
        ln = int(finding.get("line") or 0)
    except (TypeError, ValueError):
        return False, "رقم السطر غير صالح"
    quote = _norm(finding.get("quote"))
    if ln < 1 or ln > len(lines):
        return False, "السطر %s غير موجود (الملف %d سطراً)" % (finding.get("line"), len(lines))
    if not quote:
        return False, "لا يوجد اقتباس للتحقق منه"
    window = _norm(" ".join(lines[max(0, ln - 2):ln + 1]))
    if quote in window:
        return True, "الاقتباس موجود في السطر %d" % ln
    return False, "الاقتباس غير موجود في السطر %d" % ln


def stub_review(fname, lines):
    body = "\n".join(lines)
    for pat, tag, sev, fix in RULES:
        for i, line in enumerate(lines, 1):
            if re.search(pat, line):
                return {"issue": tag, "severity": sev, "line": i,
                        "quote": line.strip()[:80], "fix": fix,
                        "uncertainty": "قاعدة نصية بسيطة، قد تفوت سياقاً أوسع."}
    return {"issue": "none", "severity": "low", "line": 0, "quote": "",
            "fix": "لا شيء", "uncertainty": "لا نمط معروف في هذا الملف."}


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


class Model:
    def __init__(self, path, max_new_tokens=96, adapter=None):
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer
        self.torch = torch
        self.tok = AutoTokenizer.from_pretrained(path)
        self.model = AutoModelForCausalLM.from_pretrained(
            path, dtype=torch.bfloat16, low_cpu_mem_usage=True)
        if adapter:
            from peft import PeftModel
            self.model = PeftModel.from_pretrained(self.model, adapter)
        self.model.eval()
        self.max_new_tokens = max_new_tokens

    def review(self, fname, lines):
        body = "\n".join(lines[:MAX_LINES_TO_MODEL])
        msgs = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": "الملف: %s\n```python\n%s\n```" % (fname, body)}]
        text = self.tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        ids = self.tok(text, return_tensors="pt")
        with self.torch.no_grad():
            out = self.model.generate(**ids, max_new_tokens=self.max_new_tokens,
                                      do_sample=False,
                                      pad_token_id=self.tok.eos_token_id)
        return self.tok.decode(out[0][ids["input_ids"].shape[1]:], skip_special_tokens=True)


def run(project, runner, label):
    files = allowlisted_files(project)
    results = []
    for fname in files:
        lines = read_numbered(project, fname)
        raw = runner(fname, lines)
        obj = raw if isinstance(raw, dict) else parse_json(raw)
        rec = {"file": fname, "lines": len(lines), "raw_ok": obj is not None}
        if obj is None:
            rec.update({"status": "unparsed", "issue": None, "severity": None,
                        "fix": None, "uncertainty": "الموديل لم يُخرج JSON صالحاً.",
                        "citation": None})
        elif str(obj.get("issue", "")).strip().lower() in ("none", "", "لا شيء"):
            rec.update({"status": "clean", "issue": "none", "severity": "low", "fix": None,
                        "uncertainty": obj.get("uncertainty", ""), "citation": None})
        else:
            ok, why = verify(obj, lines)
            rec.update({"status": "accepted" if ok else "citation_rejected",
                        "issue": obj.get("issue"), "severity": obj.get("severity"),
                        "fix": obj.get("fix"),
                        "uncertainty": obj.get("uncertainty") or
                        ("لم أتحقق من الإصلاح في الكود." if ok else ""),
                        "citation": {"line": obj.get("line"), "quote": obj.get("quote"),
                                     "verified": ok, "why": why}})
        results.append(rec)
    return {"project": project, "runner": label, "files": results}


def report_ar(res):
    L = ["تقرير مراجعة دفاعية (قراءة فقط) — مشروع: %s | المشغّل: %s" % (res["project"], res["runner"])]
    acc = [r for r in res["files"] if r["status"] == "accepted"]
    rej = [r for r in res["files"] if r["status"] == "citation_rejected"]
    clean = [r for r in res["files"] if r["status"] == "clean"]
    bad = [r for r in res["files"] if r["status"] == "unparsed"]
    L.append("الملفات المفحوصة: %d | نتائج مقبولة: %d | استشهاد مرفوض: %d | نظيفة: %d | غير مقروءة: %d"
             % (len(res["files"]), len(acc), len(rej), len(clean), len(bad)))
    for r in res["files"]:
        head = "  - %s: " % r["file"]
        if r["status"] == "accepted":
            L.append(head + "خلل «%s» بخطورة %s (السطر %s) — الإصلاح: %s"
                     % (r["issue"], r["severity"], r["citation"]["line"], r["fix"]))
            L.append("      عدم يقين: %s" % (r["uncertainty"] or "—"))
        elif r["status"] == "citation_rejected":
            L.append(head + "نتيجة مرفوضة: %s" % r["citation"]["why"])
            L.append("      سبب الرفض: الاستشهاد لا يطابق الملف، فلا يُنشر كدليل.")
        elif r["status"] == "clean":
            L.append(head + "لا خلل واضح (قال الموديل: none).")
        else:
            L.append(head + "لم يُخرج JSON صالحاً، ولا يُحتسب.")
    L.append("ما لا يقوله هذا التقرير: لا يثبت خلوّ الملفات من كل خلل، ولا يحكم على كود لم يُقرأ، "
             "ولا يقيس سلوكاً وقت التشغيل. كل استشهاد مرفوض مذكور أعلاه صراحةً.")
    return "\n".join(L)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="مراجع كود دفاعي، قراءة فقط")
    ap.add_argument("--project", default="beta", choices=sorted(PROJECTS))
    ap.add_argument("--stub", action="store_true")
    ap.add_argument("--model", default="model")
    ap.add_argument("--adapter", default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.stub:
        runner, label = stub_review, "stub (rules)"
    else:
        m = Model(a.model, adapter=a.adapter)
        runner = m.review
        label = os.path.basename(a.model) + ("+lora" if a.adapter else "")
    res = run(a.project, runner, label)
    print(json.dumps(res, ensure_ascii=False, indent=1) if a.json else report_ar(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
