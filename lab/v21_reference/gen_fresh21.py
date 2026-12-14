"""Fresh evaluation set for v2.1, generated from LABELING_POLICY.md (written first).

Every case carries an optional `history` header line, so the three device states can be
tested: known (in a complete baseline), unseen (absent from a complete baseline), unknown
(no baseline, or a baseline marked partial). Labels come from the policy document, not
from signals.py.

  python3 gen_fresh21.py            # writes data/fresh_v21.jsonl (16 cases)
"""
import json, random
from collections import Counter

from gen_data import SYS, UNC, STEPS, answer, ip, ts, ln, day, FAR, DEVS, A_NAMES, A_CITIES, POOLS
import signals as sig

C_NAMES = ["amr.fouad", "salma.hosny", "hazem.adel", "nesma.fathi", "tamer.said", "yasmin.nabil",
           "walid.omar", "hala.mahmoud", "fady.samir", "nourhan.adel", "ashraf.hany", "menna.tarek"]
C_CITIES = ["بنها", "المنيا", "قنا", "الإسماعيلية", "دمنهور", "بلبيس"]


def hist(known, window="90d", completeness="complete"):
    return f"history known_devices={','.join(known)} window={window} completeness={completeness}"


def t_known_switch(rng, N, C, P):
    u = rng.choice(N); i = ip(rng, P); c = rng.choice(C); d1, d2 = rng.sample(DEVS, 2); D = day(rng)
    L = [hist([d1, d2]),
         ln(ts(D, 8, 50), u, i, c, d1, "login_ok", 1),
         ln(ts(D, 14, 10), u, i, c, d2, "login_ok", 1),
         ln(ts(D, 14, 25), u, i, c, d2, "file_open", 1)]
    return L, "طبيعي", "منخفض", [f"user={u}", f"device={d2}"], "normal_known_switch"


def t_unseen_complete(rng, N, C, P):
    u = rng.choice(N); i = ip(rng, P); c = rng.choice(C); d1, d2 = rng.sample(DEVS, 2); D = day(rng)
    L = [hist([d1]),
         ln(ts(D, 9, 0), u, i, c, d1, "login_ok", 1),
         ln(ts(D, 13, 30), u, i, c, d2, "login_ok", 1)]
    return L, "غير حاسم", "متوسط", [f"user={u}", f"device={d2}"], "amb_unseen_complete"


def t_unknown_no_history(rng, N, C, P):
    u = rng.choice(N); i = ip(rng, P); c = rng.choice(C); d1, d2 = rng.sample(DEVS, 2); D = day(rng)
    L = [ln(ts(D, 9, 0), u, i, c, d1, "login_ok", 1),
         ln(ts(D, 13, 30), u, i, c, d2, "login_ok", 1)]
    return L, "غير حاسم", "متوسط", [f"user={u}", f"device={d2}"], "amb_unknown_no_history"


def t_partial_history(rng, N, C, P):
    u = rng.choice(N); i = ip(rng, P); c = rng.choice(C); d1, d2 = rng.sample(DEVS, 2); D = day(rng)
    L = [hist([d1], window="90d", completeness="partial"),
         ln(ts(D, 9, 0), u, i, c, d1, "login_ok", 1),
         ln(ts(D, 13, 30), u, i, c, d2, "login_ok", 1)]
    return L, "غير حاسم", "متوسط", [f"user={u}", f"device={d2}"], "amb_partial_history"


def t_stale_history(rng, N, C, P):
    """Baseline older than 180 days: the listed device is not confirmed known."""
    u = rng.choice(N); i = ip(rng, P); c = rng.choice(C); d1, d2 = rng.sample(DEVS, 2); D = day(rng)
    L = [hist([d1], window="400d", completeness="complete"),
         ln(ts(D, 9, 0), u, i, c, d1, "login_ok", 1),
         ln(ts(D, 13, 30), u, i, c, d2, "login_ok", 1)]
    return L, "غير حاسم", "متوسط", [f"user={u}", f"device={d2}"], "amb_stale_history"


def t_routine_history(rng, N, C, P):
    u = rng.choice(N); i = ip(rng, P); c = rng.choice(C); d = rng.choice(DEVS); D = day(rng); h = rng.randint(8, 16)
    L = [hist([d, "iPhone"]),
         ln(ts(D, h, 12), u, i, c, d, "login_ok", 1),
         ln(ts(D, h, 40), u, i, c, d, "file_open", 1)]
    return L, "طبيعي", "منخفض", [f"ip={i}", f"user={u}"], "normal_routine_history"


def t_brute(rng, N, C, P):
    us = rng.sample(N, 4); i = ip(rng, P); f = rng.choice(FAR); d = rng.choice(DEVS); D = day(rng); h = rng.randint(1, 4)
    L = [ln(ts(D, h, 2 * k), rng.choice(us), i, f, d, "login_fail", 0) for k in range(3)]
    L.append(f"… +9 محاولات فاشلة بنفس المصدر {i}")
    L.append(ln(ts(D, h, 40), us[0], i, f, d, "login_ok", 0))
    return L, "مشتبه", "مرتفع", [f"ip={i}", f"user={us[0]}"], "susp_brute"


def t_nat(rng, N, C, P):
    us = rng.sample(N, 3); i = ip(rng, P); c = rng.choice(C); D = day(rng)
    devs = rng.sample(DEVS, 3)
    L = [hist(devs + ["iPhone"])]
    L += [ln(ts(D, 9, 5 + k * 3), x, i, c, devs[k], "login_ok", 1) for k, x in enumerate(us)]
    return L, "طبيعي", "منخفض", [f"ip={i}"], "normal_lookalike_nat"


def t_reset(rng, N, C, P):
    u = rng.choice(N); i = ip(rng, P); f = rng.choice(FAR); d = rng.choice(DEVS); D = day(rng)
    L = [ln(ts(D, 3, 10), u, i, f, d, "password_reset", 0),
         ln(ts(D, 3, 20), u, i, f, d, "login_ok", 0),
         ln(ts(D, 3, 25), u, i, f, d, "mail_read", 0)]
    return L, "مشتبه", "مرتفع", [f"user={u}", f"ip={i}"], "susp_reset_takeover"


FAMILIES = [t_known_switch, t_unseen_complete, t_unknown_no_history, t_partial_history,
            t_routine_history, t_brute, t_nat, t_reset]

BLIND = [(t_routine_history, 3), (t_known_switch, 3), (t_unseen_complete, 3), (t_stale_history, 3),
         (t_partial_history, 2), (t_unknown_no_history, 1), (t_brute, 1)]


def build_blind(path="data/blind_v21.jsonl", seed=777):
    """Small blind check, generated after the rubric (including the stale rule) was frozen."""
    rng = random.Random(seed)
    rows = []
    for fam, k in BLIND:
        for _ in range(k):
            L, v, s, keys, tname = fam(rng, C_NAMES, C_CITIES, POOLS["C"])
            log = "\n".join(L)
            rows.append({"id": f"blind-{len(rows):03d}", "system": SYS, "log": log,
                         "signals_block": sig.render_block(sig.features(log)),
                         "user": "سجلات اصطناعية:\n" + log + "\n\n"
                                 + sig.render_block(sig.features(log)) + "\n\nحلّل وأخرج JSON.",
                         "assistant": answer(v, s, [k2.replace("=", " = ") for k2 in keys]),
                         "expect": {"verdict": v, "severity": s, "evidence_keys": keys, "template": tname,
                                    "group": "normal" if v == "طبيعي" else "ambiguous" if v == "غير حاسم" else "suspicious"}})
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))
    dis = [r["id"] for r in rows if sig.policy(sig.features(r["log"]))["verdict"] != r["expect"]["verdict"]]
    print(path, len(rows), dict(__import__("collections").Counter(r["expect"]["verdict"] for r in rows)),
          "policy disagreements:", len(dis), dis)


def main():
    rng = random.Random(211)
    rows = []
    for rep in range(2):
        for fam in FAMILIES:
            L, v, s, keys, tname = fam(rng, C_NAMES, C_CITIES, POOLS["C"])
            log = "\n".join(L)
            rows.append({"id": f"v21-{len(rows):03d}", "system": SYS, "log": log,
                         "signals_block": sig.render_block(sig.features(log)),
                         "user": "سجلات اصطناعية:\n" + log + "\n\n"
                                 + sig.render_block(sig.features(log)) + "\n\nحلّل وأخرج JSON.",
                         "assistant": answer(v, s, [k.replace("=", " = ") for k in keys]),
                         "expect": {"verdict": v, "severity": s, "evidence_keys": keys, "template": tname,
                                    "group": "normal" if v == "طبيعي" else "ambiguous" if v == "غير حاسم" else "suspicious"}})
    with open("data/fresh_v21.jsonl", "w", encoding="utf-8") as f:
        f.write("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))
    print(len(rows), dict(Counter(r["expect"]["verdict"] for r in rows)),
          dict(Counter(r["expect"]["template"] for r in rows)))
    # rubric vs policy agreement (reported honestly: the rules were written to this rubric)
    dis = [(r["id"], r["expect"]["template"], r["expect"]["verdict"], sig.policy(sig.features(r["log"]))["verdict"])
           for r in rows if sig.policy(sig.features(r["log"]))["verdict"] != r["expect"]["verdict"]]
    print("policy vs rubric disagreements:", len(dis))
    for d in dis:
        print("  ", d)


if __name__ == "__main__":
    main()
    build_blind()
