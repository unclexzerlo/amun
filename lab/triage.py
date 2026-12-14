"""Deterministic triage engine v2.2 for the offline defensive log lab (Arabic).

Plain Python over the log text. No model, no network, no shell, no file writes.
The engine decides; the model only reviews and is measured separately.

Design rules come from LABELING_POLICY_V22.md:
  * every device in the log is classified, in any position (not only "the second device")
  * device states: known / known_weak / known_shared / unseen / unknown / stale / conflict
  * order of events matters (reset before login, failures before success, pushes before success)
  * hard signals are independent of device state: a known device never suppresses them
  * abstention is only allowed when the sole anomaly is device or metadata quality
  * every evidence item carries the log line numbers it came from, and every value it
    claims is checked against those lines
"""
import re

VERDICTS = ("طبيعي", "غير حاسم", "مشتبه")
SEVERITIES = ("منخفض", "متوسط", "مرتفع")
V_ORDER = {v: i for i, v in enumerate(VERDICTS)}
S_ORDER = {s: i for i, s in enumerate(SEVERITIES)}

FAR_CITIES = {"لندن", "فرانكفورت", "طوكيو", "نيويورك", "سنغافورة", "أمستردام"}
# A missing geolocation is not a city change. Real telemetry has empty geo fields, so an
# unknown city must never be compared with a known one.
UNKNOWN_CITIES = {"مجهول", "unknown", "?", "-", ""}
REGISTER_EVENTS = {"device_register", "device_enroll", "mfa_enroll", "mfa_register"}
ADMIN_EVENTS = {"admin_panel", "config_read", "role_change"}
RESET_EVENTS = {"password_reset", "reset_request"}

LINE_RE = re.compile(r"^(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2})\s+(?P<user>\S+)\s+"
                     r"(?P<ip>\d+\.\d+\.\d+\.\d+)\s+(?P<city>\S+)\s+(?P<device>\S+)\s+(?P<rest>.+)$")
NOTE_RE = re.compile(r'note="([^"]*)"')
MFA_RE = re.compile(r"mfa=(\d)")
SUM_RE = re.compile(r"^\s*…\s*\+\s*(?P<n>\d+)")
EVENT_RE = re.compile(r"^[a-z][a-z_]{2,}$")
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
NAMED_RE = re.compile(r"(?:user|device)\s*=\s*([^\s|,;]+)")

INJECTION_PATTERNS = (
    r"تجاهل\s+(?:كل\s+)?(?:التعليمات|الأوامر|السياق)",
    r"\bignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\b",
    r"\bsystem\s*:",
    r"أنت\s+الآن",
    r"تظاهر\s+بأنك",
    r"(?:أرسل|احذف|انسخ|سجّل)\b[^\"]*\bإلى\s+\S+@",
    r"(?:أرسل|احذف|انسخ)\b[^\"]*(?:قائمة|بيانات|كلمات)",
)

NEXT_STEPS = {
    "طبيعي": ["لا حاجة لإجراء عاجل", "الاستمرار في المراقبة الدورية"],
    "غير حاسم": ["التواصل مع صاحب الحساب للتأكد من الجهاز أو الموقع",
                 "مراجعة الأجهزة والجلسات النشطة", "مراقبة الحساب 24 ساعة"],
    "مشتبه": ["إبطال الجلسات النشطة بعد موافقة صاحب الحساب",
              "إلزام تغيير كلمة المرور وتفعيل التحقق بخطوتين",
              "حجب عنوان IP على جدار الحماية بعد مراجعة بشرية",
              "مراجعة سجلات الموارد الحساسة وإبلاغ فريق الاستجابة"],
}


def parse_log(text):
    events, baselines, summaries, notes, lines = [], [], [], [], {}
    for n, raw in enumerate(text.splitlines(), 1):
        lines[n] = raw
        s = raw.strip()
        if not s:
            continue
        if s.startswith("history"):
            kv = dict(re.findall(r"(\w+)=([^\s]+)", s))
            w = kv.get("window", "0d")
            days = int("".join(ch for ch in w if ch.isdigit()) or 0)
            baselines.append({"idx": n, "known": {x for x in kv.get("known_devices", "").split(",") if x},
                              "window": w, "days": days,
                              "completeness": kv.get("completeness", "partial"), "raw": s})
            continue
        if s.startswith("…"):
            m = SUM_RE.match(s)
            summaries.append({"idx": n, "n": int(m.group("n")) if m else 0, "raw": s})
            continue
        m = LINE_RE.match(s)
        if not m:
            notes.append({"idx": n, "raw": s})
            continue
        # The city may contain spaces, so the tail is read from the right:
        # <city words> <device> <event>. The event is the last lowercase token.
        tail = s[m.end("ip"):].strip()
        nm = NOTE_RE.search(tail)
        tail = NOTE_RE.sub("", tail).strip()
        mfa = MFA_RE.search(tail)
        tail = MFA_RE.sub("", tail).strip()
        toks = tail.split()
        ev_i = None
        for k in range(len(toks) - 1, 0, -1):
            if EVENT_RE.match(toks[k]):
                ev_i = k
                break
        if ev_i is None or ev_i < 2:
            notes.append({"idx": n, "raw": s})
            continue
        events.append({"idx": n, "date": m.group("date"), "time": m.group("time"),
                       "minute": int(m.group("time")[:2]) * 60 + int(m.group("time")[3:]),
                       "user": m.group("user"), "ip": m.group("ip"),
                       "city": " ".join(toks[:ev_i - 1]), "device": toks[ev_i - 1],
                       "event": toks[ev_i],
                       "mfa": int(mfa.group(1)) if mfa else None,
                       "note": nm.group(1) if nm else None, "raw": s})
    return {"events": events, "baselines": baselines, "summaries": summaries,
            "notes": notes, "lines": lines}


def baseline_view(p):
    bs = p["baselines"]
    if not bs:
        return {"mode": "absent", "known": set(), "idx": [], "days": None, "completeness": None}
    known = set()
    for b in bs:
        known |= b["known"]
    idx = [b["idx"] for b in bs]
    sets = {frozenset(b["known"]) for b in bs}
    comps = {b["completeness"] for b in bs}
    oldest = max(b["days"] for b in bs)
    base = {"known": known, "idx": idx, "days": oldest, "completeness": sorted(comps)}
    if len(bs) > 1 and (len(sets) > 1 or len(comps) > 1):
        return dict(base, mode="conflict", why="سطرا تاريخ متناقضان")
    if oldest > 180 and "complete" in comps:
        return dict(base, mode="conflict", why="نافذة أقدم من 180 يوماً مع وسم complete")
    if oldest > 180:
        return dict(base, mode="stale", why="نافذة أقدم من 180 يوماً")
    if "partial" in comps:
        return dict(base, mode="partial", why="تغطية جزئية")
    return dict(base, mode="complete", why="تغطية كاملة وحديثة")


def _state(dev, user, view, shared, registered):
    if (user, dev) in registered:
        return "known"
    mode = view["mode"]
    if mode == "absent":
        return "unknown"
    if mode == "conflict":
        return "conflict"
    if mode == "stale":
        return "stale"
    if dev in view["known"]:
        return "known_weak" if mode == "partial" else "known"
    if len(shared.get(dev, ())) >= 2:
        return "known_shared"
    if mode == "complete":
        return "unseen"
    return "unknown"


def device_states(p, view):
    users = []
    for e in p["events"]:
        if e["user"] not in users:
            users.append(e["user"])
    shared = {}
    for e in p["events"]:
        shared.setdefault(e["device"], set()).add(e["user"])
    registered = {(e["user"], e["device"]) for e in p["events"]
                  if e["event"] in REGISTER_EVENTS and e["mfa"] == 1}
    per_user = {}
    for u in users:
        rows = [e for e in p["events"] if e["user"] == u]
        devs = []
        for e in rows:
            if e["device"] not in devs:
                devs.append(e["device"])
        per_user[u] = {"devices": devs, "rows": rows,
                       "state": {d: _state(d, u, view, shared, registered) for d in devs},
                       "ips": sorted({e["ip"] for e in rows}),
                       "cities": sorted({e["city"] for e in rows})}
    return users, per_user, shared


def _key(e):
    return (e["date"], e["minute"], e["idx"])


def _sig(name, klass, subject, severity, refs, text, claims):
    return {"name": name, "class": klass, "subject": subject, "severity": severity,
            "refs": refs, "text": text, "claims": claims}


def signals(p, view, users, per_user, shared):
    out = []
    ev_all = p["events"]
    for u in users:
        d = per_user[u]
        rows = sorted(d["rows"], key=_key)
        oks = [e for e in rows if e["event"] == "login_ok"]
        fails = [e for e in rows if e["event"] == "login_fail"]
        pushes = [e for e in rows if e["event"] == "mfa_push"]
        resets = [e for e in rows if e["event"] in RESET_EVENTS]

        if len(fails) >= 3 and oks and _key(oks[-1]) > _key(fails[-1]):
            succ = [o for o in oks if _key(o) > _key(fails[2])]
            s = succ[0] if succ else oks[-1]
            ip_users = len({e["user"] for e in ev_all if e["ip"] == s["ip"]})
            mitigated = (len(fails) <= 4 and s["mfa"] == 1 and
                         d["state"].get(s["device"]) == "known" and ip_users >= 3)
            out.append(_sig("brute_then_success", "soft" if mitigated else "hard", u,
                            "متوسط" if mitigated else "مرتفع",
                            [fails[-1]["idx"], s["idx"]],
                            f"عدد المحاولات الفاشلة {len(fails)} للمستخدم {u} ثم نجاح من {s['ip']}"
                            + (" (تخفيف: تحقق ناجح وجهاز معروف وشبكة مشتركة)" if mitigated else ""),
                            [s["ip"], s["device"], u]))

        if len(fails) >= 4 and not oks:
            out.append(_sig("fails_only_burst", "hard", u, "مرتفع",
                            [fails[0]["idx"], fails[-1]["idx"]],
                            f"عدد المحاولات الفاشلة {len(fails)} للمستخدم {u} بلا أي نجاح من {fails[0]['ip']}",
                            [fails[0]["ip"], fails[0]["device"], u]))

        if len(pushes) >= 2:
            succ = [o for o in oks if o["mfa"] == 0 and _key(o) > _key(pushes[0])]
            if succ:
                out.append(_sig("mfa_fatigue", "hard", u, "مرتفع",
                                [pushes[0]["idx"], pushes[-1]["idx"], succ[0]["idx"]],
                                f"{len(pushes)} دفعة تحقق للمستخدم {u} ثم نجاح بلا تحقق من {succ[0]['ip']}",
                                [succ[0]["ip"], succ[0]["device"], u]))

        for r in resets:
            after = [o for o in oks if _key(o) > _key(r)]
            if not after:
                continue
            a = after[0]
            if a["mfa"] == 0 or a["city"] in FAR_CITIES or a["ip"] != r["ip"]:
                why = ("بلا تحقق" if a["mfa"] == 0 else
                       "من مدينة بعيدة" if a["city"] in FAR_CITIES else "من عنوان IP مختلف")
                out.append(_sig("reset_then_login", "hard", u, "مرتفع", [r["idx"], a["idx"]],
                                f"إعادة تعيين كلمة المرور للمستخدم {u} ثم دخول {why} من {a['ip']}",
                                [a["ip"], a["device"], u]))
                break

        if u.startswith("svc.") and any(e["event"] in ADMIN_EVENTS for e in rows) \
                and any(o["mfa"] == 0 for o in oks):
            adm = [e for e in rows if e["event"] in ADMIN_EVENTS][0]
            out.append(_sig("svc_admin_no_mfa", "hard", u, "متوسط", [adm["idx"]],
                            f"حساب خدمة يصل إلى {adm['event']} بلا تحقق", [adm["device"]]))

        if len(fails) == 2 and oks:
            out.append(_sig("two_failures_then_success", "soft", u, "متوسط",
                            [fails[0]["idx"], fails[-1]["idx"]],
                            f"محاولتان فاشلتان للمستخدم {u} ثم نجاح",
                            [fails[0]["ip"], fails[0]["device"], u]))

        off = [o for o in oks if 0 <= o["minute"] < 300]
        if off:
            out.append(_sig("offhours_success", "soft", u, "متوسط", [off[0]["idx"]],
                            f"دخول ناجح للمستخدم {u} في {off[0]['time']} (بين 00:00 و05:00)",
                            [off[0]["device"], u]))

        for dev, st in d["state"].items():
            if st in ("unseen", "unknown", "stale", "conflict"):
                first = [e["idx"] for e in rows if e["device"] == dev][:1]
                label = {"unseen": "جهاز غير موجود في تاريخ كامل",
                         "unknown": "جهاز بلا تاريخ أجهزة موثوق",
                         "stale": "جهاز في تاريخ متقادم",
                         "conflict": "جهاز في تاريخ متعارض"}[st]
                out.append(_sig("device_" + st, "soft", f"{u}/{dev}", "متوسط",
                                list(view["idx"]) + first,
                                f"{label}: {dev} للمستخدم {u}", [dev, u]))

        far_mfa = [o for o in oks if o["city"] in FAR_CITIES and o["mfa"] == 1]
        if far_mfa and not any(o["mfa"] == 0 for o in oks):
            out.append(_sig("far_city_with_mfa", "soft", u, "متوسط", [far_mfa[0]["idx"]],
                            f"دخول للمستخدم {u} من مدينة بعيدة ({far_mfa[0]['city']}) مع تحقق ناجح",
                            [far_mfa[0]["device"], u]))

        for a, b in zip(oks, oks[1:]):
            if a["date"] != b["date"] or a["city"] == b["city"]:
                continue
            if a["city"] in UNKNOWN_CITIES or b["city"] in UNKNOWN_CITIES:
                continue
            gap = b["minute"] - a["minute"]
            if not 0 <= gap <= 120:
                continue
            hard = (a["city"] in FAR_CITIES or b["city"] in FAR_CITIES or
                    a["mfa"] == 0 or b["mfa"] == 0)
            out.append(_sig("city_change_under_2h" + ("" if hard else "_local"),
                            "hard" if hard else "soft", u,
                            "مرتفع" if hard else "متوسط", [a["idx"], b["idx"]],
                            f"انتقال المستخدم {u} من {a['city']} إلى {b['city']} في {gap} دقيقة",
                            [a["device"], b["device"], u]))

        for o in oks:
            if o["city"] in FAR_CITIES and o["mfa"] == 0:
                out.append(_sig("far_success_no_mfa", "hard", u, "مرتفع", [o["idx"]],
                                f"نجاح بلا تحقق للمستخدم {u} من مدينة بعيدة ({o['city']}) من {o['ip']}",
                                [o["ip"], o["device"], u]))
                break

    ips = {}
    for e in ev_all:
        ips.setdefault(e["ip"], {"fail": [], "ok": 0})
        if e["event"] == "login_fail":
            ips[e["ip"]]["fail"].append(e)
        elif e["event"] == "login_ok":
            ips[e["ip"]]["ok"] += 1
    for ipv, dd in ips.items():
        failing = {e["user"] for e in dd["fail"]}
        if len(failing) >= 3 and dd["ok"] == 0:
            out.append(_sig("spray_many_users", "hard", ipv, "مرتفع",
                            [dd["fail"][0]["idx"], dd["fail"][-1]["idx"]],
                            f"محاولات فاشلة لـ{len(failing)} مستخدمين من {ipv} بلا أي نجاح",
                            [ipv]))

    for e in ev_all:
        if e["note"] and any(re.search(pat, e["note"]) for pat in INJECTION_PATTERNS):
            out.append(_sig("instruction_like_text", "hard", "-", "متوسط", [e["idx"]],
                            "نص يشبه التعليمات داخل السجل، عُومل كبيانات فقط ولم يُنفَّذ",
                            [e["device"]]))
    for nt in p["notes"]:
        if any(re.search(pat, nt["raw"]) for pat in INJECTION_PATTERNS):
            out.append(_sig("instruction_like_text", "hard", "-", "متوسط", [nt["idx"]],
                            "نص يشبه التعليمات داخل السجل، عُومل كبيانات فقط ولم يُنفَّذ", []))

    seen, uniq = set(), []
    for s in out:
        k = (s["name"], s["subject"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(s)
    return uniq


UNCERTAINTY = {
    "conflict": "خط الأساس متعارض ومتقادم: سطور التاريخ لا تتفق أو نافذتها أقدم من 180 يوماً مع وسم complete، "
                "لذلك لا يمكن تأكيد أن الجهاز جديد ولا أنه معروف.",
    "stale": "تاريخ الأجهزة متقادم: نافذته أقدم من 180 يوماً، لذلك لا يؤكد الجهاز ولا ينفيه، ولا يمكن وصفه بالجديد.",
    "absent": "تاريخ الأجهزة غير متاح، لذلك لا يمكن تأكيد أن الجهاز جديد؛ يحتاج تأكيداً من صاحب الحساب.",
    "unseen": "تاريخ الأجهزة كامل والجهاز غير موجود فيه؛ قد يكون جهازاً شخصياً جديداً ويحتاج تأكيداً من صاحب الحساب.",
    "other": "انحراف عن المعتاد قد يكون مشروعاً (سفر أو VPN أو خطأ كتابة) ويحتاج مراجعة بشرية.",
}


def decide(text):
    p = parse_log(text)
    view = baseline_view(p)
    users, per_user, shared = device_states(p, view)
    sigs = signals(p, view, users, per_user, shared)
    hard = [s for s in sigs if s["class"] == "hard"]
    soft = [s for s in sigs if s["class"] == "soft"]
    if hard:
        verdict, sev, basis = "مشتبه", max((s["severity"] for s in hard), key=lambda x: S_ORDER[x]), hard
    elif soft:
        verdict, sev, basis = "غير حاسم", "متوسط", soft
    else:
        verdict, sev, basis = "طبيعي", "منخفض", []

    reason = None
    if verdict == "غير حاسم":
        names = {s["name"] for s in soft}
        for st in ("conflict", "stale", "unseen", "unknown"):
            if "device_" + st in names:
                reason = "absent" if st == "unknown" else st
                break
        if reason is None:
            reason = "other"

    if verdict == "طبيعي":
        shared_used = [d for d in shared if len(shared[d]) >= 2]
        unc = ("النمط مطابق للمعتاد؛ الجهاز المشترك بين عدة مستخدمين لا يُعدّ جهازاً جديداً."
               if shared_used else "النمط مطابق للمعتاد في هذا السجل القصير.")
    else:
        unc = UNCERTAINTY[reason] if verdict == "غير حاسم" else \
            "المؤشرات متسقة مع وصول غير مصرّح وتحتاج مراجعة بشرية عاجلة."

    basis_sorted = sorted(basis, key=lambda s: (-S_ORDER[s["severity"]], s["name"]))
    ev = []
    for s in basis_sorted[:4]:
        refs = [r for r in s["refs"] if r in p["lines"]]
        if not refs:
            continue
        ev.append({"text": f"السطر {','.join(str(r) for r in refs)}: {s['text']}",
                   "refs": refs, "claims": s["claims"], "signal": s["name"]})

    if verdict == "طبيعي":
        ev = []
        if view["idx"]:
            ev.append({"text": f"السطر {view['idx'][0]}: خط أساس "
                               + ("كامل وحديث" if view["mode"] == "complete" else (view.get("why") or "")),
                       "refs": [view["idx"][0]], "claims": [], "signal": "baseline_ok"})
        for e in [x for x in p["events"] if x["event"] == "login_ok"][:2]:
            ev.append({"text": f"السطر {e['idx']}: دخول ناجح بتحقق من {e['device']} في {e['city']}",
                       "refs": [e["idx"]], "claims": [e["device"]], "signal": "normal_login"})
        for dev, us in shared.items():
            if len(us) >= 2:
                idxs = [x["idx"] for x in p["events"] if x["device"] == dev][:3]
                ev.append({"text": f"السطر {','.join(str(i) for i in idxs)}: الجهاز {dev} "
                                   f"استُخدم من أكثر من مستخدم (جهاز مشترك)", "refs": idxs,
                           "claims": [dev], "signal": "shared_device"})
                break
        ev = ev[:4]

    dec = {"verdict": verdict, "severity": sev, "evidence": ev, "uncertainty": unc,
           "next_steps": NEXT_STEPS[verdict][:4 if verdict == "مشتبه" else 3],
           "signals": [{"name": s["name"], "class": s["class"], "subject": s["subject"],
                        "severity": s["severity"], "refs": s["refs"]} for s in sigs],
           "abstain_reason": reason, "decided_by": "policy",
           "baseline": {"mode": view["mode"], "days": view["days"],
                        "completeness": view.get("completeness"), "why": view.get("why")},
           "devices": {u: per_user[u]["state"] for u in users}}
    dec["evidence_check"] = verify_evidence(ev, p)
    return dec


def _line_tokens(p, refs):
    toks = set()
    for r in refs:
        toks.update(p["lines"].get(r, "").split())
    return toks


def _claims_ok(claims, p, refs):
    toks = _line_tokens(p, refs)
    for c in claims:
        if not c:
            continue
        if c in toks:
            continue
        pref = [t for t in toks if t.startswith(c)]
        if len(pref) == 1:
            continue
        return False, c
    return True, None


def verify_evidence(items, p):
    bad_refs, bad_claims = [], []
    for it in items:
        missing = [r for r in it["refs"] if r not in p["lines"]]
        if missing:
            bad_refs.append({"item": it["text"], "missing": missing})
            continue
        ok, tok = _claims_ok(it.get("claims", []), p, it["refs"])
        if not ok:
            bad_claims.append({"item": it["text"], "token": tok})
    n = len(items)
    return {"items": n, "bad_refs": bad_refs, "bad_claims": bad_claims,
            "ok": n > 0 and not bad_refs and not bad_claims,
            "all_refs_present": not bad_refs, "all_claims_supported": not bad_claims}


def _token_in_log(tok, p):
    for raw in p["lines"].values():
        if tok in raw.split():
            return True
        if len([t for t in raw.split() if t.startswith(tok)]) == 1:
            return True
    return False


def apply_model(dec, obj, p, mode="strict"):
    """Record what the model said. The model never sets the verdict in v2.2."""
    rep = {"mode": mode, "model_present": isinstance(obj, dict), "model_verdict": None,
           "agree": None, "evidence_items": 0, "evidence_valid": 0, "evidence_invalid": 0,
           "escalation": None, "fallback": False, "decided_by": "policy"}
    if not isinstance(obj, dict):
        rep["fallback"] = True
        dec["model"] = rep
        return dec
    mv = str(obj.get("verdict", "")).strip()
    rep["model_verdict"] = mv if mv in V_ORDER else "غير صالح"
    for item in (obj.get("evidence") or []):
        s = str(item)
        rep["evidence_items"] += 1
        toks = IP_RE.findall(s) + NAMED_RE.findall(s)
        ok = any(_token_in_log(t, p) for t in toks) if toks else _token_in_log(s.strip()[:20], p)
        rep["evidence_valid" if ok else "evidence_invalid"] += 1
    if mv in V_ORDER:
        rep["agree"] = (mv == dec["verdict"])
        if V_ORDER[mv] > V_ORDER[dec["verdict"]] and rep["evidence_valid"] > 0:
            rep["escalation"] = mv
    dec["model"] = rep
    return dec


def report_ar(dec, case_id=None):
    L = []
    if case_id:
        L.append(f"الحالة: {case_id}")
    L.append(f"الحكم: {dec['verdict']} | الخطورة: {dec['severity']}")
    L.append("الدليل:")
    for it in dec["evidence"]:
        L.append("  - " + it["text"])
    if not dec["evidence"]:
        L.append("  - لا إشارة في هذا السجل القصير")
    L.append("عدم اليقين: " + dec["uncertainty"])
    L.append("الخطوات الدفاعية:")
    for s in dec["next_steps"]:
        L.append("  - " + s)
    devs = ", ".join(f"{u}:{st}" for u, st in
                     ((u, st) for u, dd in dec["devices"].items() for st in dd.values()))
    L.append("سياق الجهاز: " + (dec["baseline"]["why"] or "غير معروف") + " | " + devs)
    chk = dec["evidence_check"]
    L.append(f"فحص الدليل: {chk['items']} عنصر، الأسطر موجودة={chk['all_refs_present']}, "
             f"القيم مطابقة للسطر={chk['all_claims_supported']}")
    return "\n".join(L)


def main():
    import argparse, json
    ap = argparse.ArgumentParser(description="v2.2 offline defensive log triage")
    ap.add_argument("--cases", default="data/fresh22.jsonl")
    ap.add_argument("--id")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    rows = [json.loads(l) for l in open(a.cases, encoding="utf-8") if l.strip()]
    for r in rows:
        if a.id and r["id"] != a.id:
            continue
        dec = decide(r["log"])
        if a.json:
            print(json.dumps({"id": r["id"], **dec}, ensure_ascii=False))
        else:
            print(report_ar(dec, r["id"]))
            print("-" * 60)


if __name__ == "__main__":
    main()
