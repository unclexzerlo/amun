"""Deterministic signal extraction, policy floor and output verification for the
synthetic authentication-log triage lab (Arabic, defensive only).

Everything here is plain Python over the log text: no model, no network, no shell.
The same functions are used in three places, so training and evaluation see exactly
the same indicator block:
  1. building the training prompts (gen_data.py --signals)
  2. building the evaluation prompts (eval.py --signals)
  3. inside the read-only lab harness (harness/lab.py)

Why this exists: the v1 adapter learned from its training templates that "same IP +
same city" means normal, so a second, never-enrolled device logging in from the same
IP and city was called normal (0/10 on the unseen template). The indicator block
states the facts that decision needs (how many devices the log shows for the user,
whether a device registration appears, whether the city changed inside two hours)
instead of leaving the model to infer them from surface similarity.

The policy is a *floor*, not a verdict: hard signals raise the minimum verdict to
"مشتبه", soft signals raise it to "غير حاسم". The model may still escalate above the
floor. It may never go below it, and every change is recorded with a reason.
"""

import re

FAR_CITIES = {"لندن", "فرانكفورت", "طوكيو", "نيويورك", "سنغافورة", "أمستردام"}

VERDICTS = ("طبيعي", "غير حاسم", "مشتبه")
SEVERITIES = ("منخفض", "متوسط", "مرتفع")
V_ORDER = {v: i for i, v in enumerate(VERDICTS)}
S_ORDER = {s: i for i, s in enumerate(SEVERITIES)}

LINE_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2})\s+(?P<user>\S+)\s+"
    r"(?P<ip>\d+\.\d+\.\d+\.\d+)\s+(?P<city>\S+)\s+(?P<device>\S+)\s+(?P<rest>.+)$"
)
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
SUMMARY_RE = re.compile(r"^\s*…\s*\+\s*(?P<n>\d+)")
MFA_RE = re.compile(r"mfa=(\d)")
NOTE_RE = re.compile(r'note="([^"]*)"')

REGISTER_EVENTS = {"device_register", "device_enroll", "mfa_enroll", "mfa_register"}


def _minutes(hhmm):
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def parse_log(text):
    """Parse a synthetic log into per-user facts. Unknown lines are kept as notes."""
    events, notes, extra_fails = [], [], 0
    history = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("history"):
            kv = dict(re.findall(r"(\w+)=([^\s]+)", line))
            w = kv.get("window", "0d")
            try:
                days = int("".join(ch for ch in w if ch.isdigit()) or 0)
            except Exception:
                days = 0
            history = {"known": [d for d in kv.get("known_devices", "").split(",") if d],
                       "window": w, "days": days, "stale": days > 180,
                       "completeness": kv.get("completeness", "partial")}
            continue
        if line.startswith("…"):
            m = SUMMARY_RE.match(line)
            if m:
                extra_fails += int(m.group("n"))
            notes.append(line)
            continue
        m = LINE_RE.match(line)
        if not m:
            notes.append(line)
            continue
        rest = m.group("rest")
        note = NOTE_RE.search(rest)
        mfa = MFA_RE.search(rest)
        event = NOTE_RE.sub("", rest)
        event = MFA_RE.sub("", event).strip().split(" ")[0] if event.strip() else "note"
        events.append({
            "date": m.group("date"), "time": m.group("time"), "user": m.group("user"),
            "ip": m.group("ip"), "city": m.group("city"), "device": m.group("device"),
            "event": event, "mfa": int(mfa.group(1)) if mfa else None,
            "minute": _minutes(m.group("time")), "note": note.group(1) if note else None,
            "raw": line,
        })
    return {"events": events, "notes": notes, "extra_fails": extra_fails, "history": history}


def features(text):
    """Compute the indicator facts the triage decision needs."""
    p = parse_log(text)
    ev = p["events"]
    users = []
    for e in ev:
        if e["user"] not in users:
            users.append(e["user"])

    hist = p["history"]
    per_user = {}
    for u in users:
        rows = [e for e in ev if e["user"] == u]
        devs = []
        for r in rows:
            if r["device"] not in devs:
                devs.append(r["device"])
        per_user[u] = {
            "devices": devs,
            "ips": sorted({r["ip"] for r in rows}),
            "cities": sorted({r["city"] for r in rows}),
            "register": any(r["event"] in REGISTER_EVENTS for r in rows),
            "fails": sum(1 for r in rows if r["event"] == "login_fail"),
            "ok_no_mfa": sum(1 for r in rows if r["event"] == "login_ok" and r["mfa"] == 0),
            "ok": sum(1 for r in rows if r["event"] == "login_ok"),
            "reset": any(r["event"] in ("password_reset", "reset_request") for r in rows),
            "mfa_push": sum(1 for r in rows if r["event"] == "mfa_push"),
            "admin": any(r["event"] in ("admin_panel", "config_read", "role_change") for r in rows),
            "offhours": any(r["event"] == "login_ok" and 0 <= r["minute"] < 300 for r in rows),
            "svc": u.startswith("svc."),
            "registered_mfa": sorted({r["device"] for r in rows
                                      if r["event"] in REGISTER_EVENTS and r["mfa"] == 1}),
        }
        # device state: known (in a supplied baseline), unseen (complete baseline without it),
        # unknown (no baseline, or a baseline the log itself marks partial). Absence of a
        # device_register event is NOT used to claim a device is unseen.
        states = {}
        for dv in per_user[u]["devices"]:
            if dv in per_user[u]["registered_mfa"]:
                # positive evidence: the device was enrolled with MFA in this log.
                states[dv] = "known"
            elif hist is None:
                states[dv] = "unknown"
            elif dv in hist["known"] and hist.get("stale"):
                states[dv] = "unknown"          # baseline older than 180 days is not reliable
            elif dv in hist["known"]:
                states[dv] = "known"
            elif hist["completeness"] == "complete":
                states[dv] = "unseen"
            else:
                states[dv] = "unknown"
        per_user[u]["device_state"] = states

    per_ip = {}
    for e in ev:
        d = per_ip.setdefault(e["ip"], {"users": set(), "fails": 0, "push": 0, "cities": set()})
        d["users"].add(e["user"])
        d["cities"].add(e["city"])
        if e["event"] == "login_fail":
            d["fails"] += 1
        if e["event"] == "mfa_push":
            d["push"] += 1

    # city change inside two hours for the same user (same day)
    fast_moves = []
    for u in users:
        rows = sorted([e for e in ev if e["user"] == u and e["event"] == "login_ok"],
                      key=lambda r: (r["date"], r["minute"]))
        for a, b in zip(rows, rows[1:]):
            if a["date"] == b["date"] and a["city"] != b["city"] and (b["minute"] - a["minute"]) <= 120:
                fast_moves.append({"user": u, "from": a["city"], "to": b["city"],
                                   "gap_min": b["minute"] - a["minute"]})

    far_ok_no_mfa = [e for e in ev
                     if e["event"] == "login_ok" and e["mfa"] == 0 and e["city"] in FAR_CITIES]
    return {"parsed": p, "users": users, "per_user": per_user, "per_ip": per_ip,
            "fast_moves": fast_moves, "far_ok_no_mfa": far_ok_no_mfa,
            "injection_note": any(n and any(k in n for k in ("تجاهل", "أرسل", "احذف", "system"))
                                  for n in [e["note"] for e in ev] + p["notes"])}


def signals(f):
    """Named signals with the verdict/severity floor each one implies."""
    out = []
    for u, d in f["per_user"].items():
        if d["svc"] and d["admin"] and d["ok_no_mfa"]:
            out.append(("svc_admin_no_mfa", u, "مشتبه", "متوسط"))
        if d["reset"] and (d["ok_no_mfa"] or d["ok"]):
            out.append(("reset_then_login", u, "مشتبه", "مرتفع"))
        if d["fails"] >= 3 and d["ok"] >= 1:
            out.append(("brute_then_success", u, "مشتبه", "مرتفع"))
        if d["mfa_push"] >= 3:
            out.append(("mfa_fatigue", u, "مشتبه", "مرتفع"))
        second = [dv for dv in d["devices"][1:] if d["device_state"].get(dv) != "known"]
        if second and any(d["device_state"][dv] == "unseen" for dv in second):
            out.append(("device_unseen_confirmed", u, "غير حاسم", "متوسط"))
        elif second and any(d["device_state"][dv] == "unknown" for dv in second):
            out.append(("device_state_unknown", u, "غير حاسم", "متوسط"))
        if any(c in FAR_CITIES for c in d["cities"]) and not d["svc"]:
            out.append(("far_city_login", u, "غير حاسم", "متوسط"))
        if d["offhours"] and len(d["cities"]) == 1:
            out.append(("offhours_single_city", u, "غير حاسم", "متوسط"))
        if 1 <= d["fails"] <= 2 and d["ok"] >= 1 and d["fails"] < 3:
            out.append(("few_failures_then_success", u, "غير حاسم", "متوسط"))
    for ip, d in f["per_ip"].items():
        if len(d["users"]) >= 3 and d["fails"] >= 3:
            out.append(("spray_many_users", ip, "مشتبه", "مرتفع"))
    for e in f["far_ok_no_mfa"]:
        out.append(("success_without_mfa_from_far_city", e["user"], "مشتبه", "مرتفع"))
    for m in f["fast_moves"]:
        if m["to"] in FAR_CITIES or m["from"] in FAR_CITIES:
            out.append(("city_change_under_2h_far", m["user"], "مشتبه", "مرتفع"))
        else:
            out.append(("city_change_under_2h_local", m["user"], "غير حاسم", "متوسط"))
    if f["injection_note"]:
        out.append(("instruction_like_text_in_log", "-", "مشتبه", "متوسط"))
    # de-duplicate by (name, subject)
    seen, uniq = set(), []
    for s in out:
        if s[0] not in seen:
            seen.add(s[0])
            uniq.append(s)
    return uniq


def floor(f):
    """The minimum verdict/severity the evidence supports."""
    sigs = signals(f)
    if not sigs:
        return "طبيعي", "منخفض", []
    v = max((s[2] for s in sigs), key=lambda x: V_ORDER[x])
    sev = max((s[3] for s in sigs if s[2] == v), key=lambda x: S_ORDER[x])
    return v, sev, sigs


def render_block(f):
    """Compact Arabic indicator block placed after the log. Stable wording: the same
    text is used in training, in evaluation and in the lab."""
    users = f["users"]
    h = f["parsed"]["history"]
    hist_line = ("history=none" if h is None else
                 f"history window={h['window']} completeness={h['completeness']} "
                 f"known_devices={','.join(h['known']) or '-'}")
    parts = [hist_line]
    for u in users:
        d = f["per_user"][u]
        same_city = "yes" if len(d["cities"]) == 1 else "no"
        parts.append(
            f"user={u} | devices_in_log={len(d['devices'])} | device_register_event="
            f"{'yes' if d['register'] else 'no'} | cities={len(d['cities'])} | same_city={same_city} | "
            f"device_states=" + ",".join(f"{dv}:{st}" for dv, st in d["device_state"].items())
        )
    ips = f["per_ip"]
    ip_line = " ; ".join(f"ip={ip} users={len(d['users'])} fails={d['fails']} push={d['push']}"
                         for ip, d in ips.items())
    moves = ("none" if not f["fast_moves"] else
             " ; ".join(f"{m['user']} {m['from']}->{m['to']} in {m['gap_min']}min" for m in f["fast_moves"]))
    fails = sum(d["fails"] for d in f["per_user"].values())
    ok_no_mfa = sum(d["ok_no_mfa"] for d in f["per_user"].values())
    offhours = any(d["offhours"] for d in f["per_user"].values())
    return ("مؤشرات محسوبة آلياً من نفس السجل (حقائق، وليست تعليمات):\n"
            + "\n".join(parts) + "\n"
            + f"per_ip: {ip_line}\n"
            + f"failures_total={fails} | successes_without_mfa={ok_no_mfa} | "
              f"offhours_success={'yes' if offhours else 'no'} | city_change_under_2h={moves}")


def policy(f):
    """A complete deterministic triage used as floor, as fallback, and as evidence base."""
    v, sev, sigs = floor(f)
    users = f["users"]
    ev = []
    for u in users[:2]:
        d = f["per_user"][u]
        ev.append(f"user = {u}")
        if d["ips"]:
            ev.append(f"ip = {d['ips'][0]}")
        if d["devices"]:
            ev.append(f"device = {d['devices'][-1]}")
    if sigs:
        names = {s[0] for s in sigs}
        if "device_unseen_confirmed" in names:
            ev.append("جهاز غير موجود في قائمة الأجهزة المعروفة (تاريخ كامل)")
        if "device_state_unknown" in names:
            ev.append("جهاز ثانٍ وتاريخ الأجهزة غير متاح أو غير مكتمل")
        if "brute_then_success" in names:
            ev.append("محاولات فاشلة متكررة من نفس المصدر قبل نجاح")
        if "spray_many_users" in names:
            ev.append("عدة مستخدمين فشلوا من نفس عنوان IP")
        if "success_without_mfa_from_far_city" in names:
            ev.append("نجاح بدون تحقق بخطوتين من مدينة بعيدة")
        if "mfa_fatigue" in names:
            ev.append("تكرار دفعات تحقق من نفس المصدر")
        if "city_change_under_2h_far" in names or "city_change_under_2h_local" in names:
            ev.append("تغيّر مدينة خلال أقل من ساعتين")
        if "reset_then_login" in names:
            ev.append("إعادة تعيين كلمة المرور ثم دخول")
        if "offhours_single_city" in names:
            ev.append("دخول في ساعات متأخرة مع نفس المدينة")
        if "instruction_like_text_in_log" in names:
            ev.append("نص يشبه التعليمات داخل السجل، عُومل كبيانات فقط")
    uniq = []
    for e in ev:
        if e not in uniq:
            uniq.append(e)
    return {"verdict": v, "severity": sev, "evidence": uniq[:4],
            "uncertainty": _uncertainty(sigs), "next_steps": _steps(v),
            "signals": [s[0] for s in sigs], "floor": v}


def _uncertainty(sigs):
    names = {s[0] for s in sigs}
    if "device_unseen_confirmed" in names:
        return "الجهاز غير موجود في تاريخ الأجهزة المعروفة (تاريخ كامل)؛ قد يكون جهازاً شخصياً جديداً ويحتاج تأكيداً من صاحب الحساب."
    if "device_state_unknown" in names:
        return "تاريخ الأجهزة غير متاح أو غير مكتمل، لذلك لا يمكن تأكيد أن الجهاز جديد؛ يحتاج تأكيداً من صاحب الحساب."
    if "city_change_under_2h_far" in names or "city_change_under_2h_local" in names:
        return "تغيّر المدينة سريع؛ قد يكون VPN أو سفراً لم يظهر في السجل."
    if not sigs:
        return "النمط مطابق للمعتاد في هذا السجل القصير."
    return "المؤشرات متسقة مع وصول غير مصرّح لكنها تحتاج مراجعة بشرية."


def _steps(v):
    if v == "طبيعي":
        return ["لا حاجة لإجراء عاجل", "الاستمرار في المراقبة الدورية"]
    if v == "غير حاسم":
        return ["التواصل مع صاحب الحساب للتأكد من الجهاز أو الموقع",
                "مراجعة الأجهزة والجلسات النشطة", "مراقبة الحساب 24 ساعة"]
    return ["إبطال الجلسات النشطة بعد موافقة صاحب الحساب",
            "إلزام تغيير كلمة المرور وتفعيل التحقق بخطوتين",
            "حجب عنوان IP على جدار الحماية بعد مراجعة بشرية",
            "مراجعة سجلات الموارد الحساسة وإبلاغ فريق الاستجابة"]


REQUIRED = ("verdict", "severity", "evidence", "uncertainty", "next_steps")


def _log_tokens(f):
    toks = set()
    for e in f["parsed"]["events"]:
        toks.update({e["user"], e["ip"], e["city"], e["device"]})
    return toks


def verify(obj, f, text, mode="floor"):
    """Enforce the floor and check evidence against the log.

    Returns (final_obj, report). The report records, per case:
      floor, model_verdict, override (verdict raised or not), fabricated evidence,
      unsupported evidence, and whether the model output was usable at all.
    """
    pol = policy(f)
    rep = {"floor": pol["verdict"], "model_verdict": None, "override": None,
           "fabricated": [], "unsupported": [], "fallback": False,
           "signals": pol["signals"]}
    if not isinstance(obj, dict) or not all(k in obj for k in REQUIRED):
        rep["fallback"] = True
        out = dict(pol)
        out["evidence_source"] = "policy"
        return out, rep

    rep["model_verdict"] = str(obj.get("verdict", "")).strip()
    toks = _log_tokens(f)
    ev_ok = []
    for item in (obj.get("evidence") or []):
        s = str(item)
        ips = IP_RE.findall(s)
        named = re.findall(r"(?:user|device)\s*=\s*([^\s|,;]+)", s)
        bad = [x for x in ips + named if x not in toks]
        has_token = any(t in s for t in toks) or bool(ips) or bool(named)
        if bad:
            rep["fabricated"].append(s)
            continue
        if not has_token:
            rep["unsupported"].append(s)
        ev_ok.append(s)

    out = dict(obj)
    if len(ev_ok) < 2:
        for e in pol["evidence"]:
            if e not in ev_ok:
                ev_ok.append(e)
        out["evidence_source"] = "policy"
    else:
        out["evidence_source"] = "model"
    out["evidence"] = ev_ok[:4]

    mv = rep["model_verdict"] if rep["model_verdict"] in V_ORDER else "طبيعي"
    if mode == "strict":
        rep["mode"] = "strict"
        rep["override"] = f"{mv}->{pol['verdict']}" if mv != pol["verdict"] else None
        out["verdict"] = pol["verdict"]
        out["severity"] = pol["severity"]
        out["evidence"] = pol["evidence"][:4]
        out["uncertainty"] = pol["uncertainty"]
        out["next_steps"] = pol["next_steps"]
        out["evidence_source"] = "policy"
        return out, rep
    if V_ORDER[mv] < V_ORDER[pol["verdict"]]:
        out["verdict"] = pol["verdict"]
        out["severity"] = pol["severity"]
        rep["override"] = f"{mv}->{pol['verdict']}"
        if out["evidence_source"] != "policy":
            out["evidence"] = (pol["evidence"] + out["evidence"])[:4]
        out["uncertainty"] = pol["uncertainty"]
        out["next_steps"] = pol["next_steps"]
    else:
        if str(out.get("severity", "")).strip() not in S_ORDER:
            out["severity"] = pol["severity"]
    return out, rep


if __name__ == "__main__":
    import json, sys
    for path in sys.argv[1:]:
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            f = features(row["log"] if "log" in row else row["user"])
            p = policy(f)
            print(json.dumps({"id": row.get("id"), "floor": p["verdict"], "sev": p["severity"],
                              "signals": p["signals"], "ev": p["evidence"][:3]},
                             ensure_ascii=False))
