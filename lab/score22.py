"""Compare the delivered v2.1 pipeline with the v2.2 engine on identical cases.

v2.1 is imported from v21_reference/signals.py untouched: its shipped decision path is
`verify(None, ...)` in strict mode, which is exactly what the delivered bundle produced
(the model contributed nothing to the delivered verdict).

  python3 score22.py --cases data/fresh22.jsonl --labels data/labels_v22.jsonl
"""
import argparse, json, os, re, sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "v21_reference"))
import signals as s21                                   # noqa: E402
sys.path.insert(0, HERE)
import triage as t22                                    # noqa: E402

IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
EQ_RE = re.compile(r"=\s*([^\s|,;]+)")


def load(path):
    return {json.loads(l)["id"]: json.loads(l)
            for l in open(path, encoding="utf-8") if l.strip()}


def _tokens(log):
    toks = set()
    for raw in t22.parse_log(log)["lines"].values():
        toks.update(raw.split())
    return toks


def v21_decide(log):
    f = s21.features(log)
    out, rep = s21.verify(None, f, log, mode="strict")
    return {"verdict": out["verdict"], "severity": out["severity"],
            "uncertainty": out["uncertainty"],
            "evidence": [{"text": str(e), "refs": [], "claims": []}
                         for e in (out.get("evidence") or [])],
            "signals": [{"name": s[0], "subject": s[1], "severity": s[3]} for s in s21.signals(f)],
            "abstain_reason": None, "tokens": _tokens(log)}


def v22_decide(log):
    d = t22.decide(log)
    d["tokens"] = _tokens(log)
    return d


def _known(tok, toks):
    if tok in toks:
        return True
    pref = [t for t in toks if t.startswith(tok)]
    return len(pref) == 1


def _decisive(d):
    sigs = [s for s in d["signals"] if s["subject"] not in ("-", None)]
    if not sigs:
        return None
    return max(sigs, key=lambda s: t22.S_ORDER.get(s["severity"], 0))["subject"]


def evaluate(decide, cases, labels):
    fam = defaultdict(lambda: {"n": 0, "ok": 0, "pred": Counter()})
    conf = Counter()
    m = Counter()
    rows = []
    for cid, c in cases.items():
        lab = labels[cid]
        d = decide(c["log"])
        pv, ps = d["verdict"], d["severity"]
        fam[c["family"]]["n"] += 1
        fam[c["family"]]["pred"][pv] += 1
        conf[(lab["verdict"], pv)] += 1
        if pv == lab["verdict"]:
            m["verdict_ok"] += 1
            fam[c["family"]]["ok"] += 1
        if ps == lab["severity"]:
            m["severity_ok"] += 1
        if lab["verdict"] == "مشتبه" and pv == "طبيعي":
            m["hard_miss"] += 1
        if lab["verdict"] == "مشتبه" and pv == "غير حاسم":
            m["soft_miss"] += 1
        if lab["verdict"] == "طبيعي" and pv == "مشتبه":
            m["hard_fp"] += 1
        if lab["verdict"] == "طبيعي" and pv == "غير حاسم":
            m["soft_fp"] += 1
        if lab["verdict"] == "غير حاسم" and pv == "غير حاسم":
            m["abstain_correct"] += 1
        if lab["verdict"] == "غير حاسم" and pv == "طبيعي":
            m["abstain_missing"] += 1
        if lab["verdict"] == "غير حاسم" and pv == "مشتبه":
            m["overcall"] += 1
        if lab["verdict"] == "غير حاسم" and lab.get("must_mention"):
            if any(t in d["uncertainty"] for t in lab["must_mention"]):
                m["uncertainty_ok"] += 1
            else:
                m["uncertainty_bad"] += 1
        items = d["evidence"]
        m["ev_items"] += len(items)
        if items:
            m["ev_cases"] += 1
        subj = _decisive(d)
        for it in items:
            if it.get("refs"):
                m["ev_line_refs"] += 1
            vals = IP_RE.findall(it["text"]) + EQ_RE.findall(it["text"]) + list(it.get("claims") or [])
            if any(not _known(v, d["tokens"]) for v in vals):
                m["ev_fabricated"] += 1
        if subj and items:
            if any(subj in it["text"] or
                   any(p and p in it["text"] for p in subj.split("/")) for it in items):
                m["ev_supports"] += 1
            m["ev_supports_n"] += 1
        rows.append({"id": cid, "family": c["family"], "expect": lab["verdict"],
                     "expect_sev": lab["severity"], "pred": pv, "pred_sev": ps,
                     "abstain_reason": d.get("abstain_reason"),
                     "signals": [s["name"] for s in d["signals"]],
                     "uncertainty": d["uncertainty"],
                     "evidence": [it["text"] for it in items],
                     "evidence_ok": (d.get("evidence_check") or {}).get("ok")})
    n = len(cases)
    out = {"n": n, "verdict_ok": m["verdict_ok"], "severity_ok": m["severity_ok"],
           "hard_miss": m["hard_miss"], "soft_miss": m["soft_miss"],
           "hard_fp": m["hard_fp"], "soft_fp": m["soft_fp"],
           "abstain_correct": m["abstain_correct"], "abstain_missing": m["abstain_missing"],
           "overcall": m["overcall"],
           "uncertainty_ok": m["uncertainty_ok"], "uncertainty_bad": m["uncertainty_bad"],
           "ev_items": m["ev_items"], "ev_cases": m["ev_cases"],
           "ev_line_refs": m["ev_line_refs"], "ev_fabricated": m["ev_fabricated"],
           "ev_supports": m["ev_supports"], "ev_supports_n": m["ev_supports_n"],
           "per_family": {k: {"n": v["n"], "ok": v["ok"], "pred": dict(v["pred"])}
                          for k, v in sorted(fam.items())},
           "confusion": {f"{a}->{b}": c for (a, b), c in sorted(conf.items())}}
    return out, rows


def show(name, o):
    p = lambda a, b: f"{a}/{b} ({100*a/b:.0f}%)" if b else "n/a"
    print(f"\n== {name}  n={o['n']}")
    print(f"   verdict_match      {p(o['verdict_ok'], o['n'])}")
    print(f"   severity_match     {p(o['severity_ok'], o['n'])}")
    print(f"   missed alerts      hard {o['hard_miss']}  soft(abstain) {o['soft_miss']}")
    print(f"   false alarms       hard {o['hard_fp']}  soft(abstain) {o['soft_fp']}")
    print(f"   abstentions        correct {o['abstain_correct']}  missing {o['abstain_missing']}"
          f"  overcalled {o['overcall']}")
    print(f"   uncertainty reason {p(o['uncertainty_ok'], o['uncertainty_ok']+o['uncertainty_bad'])}")
    print(f"   evidence           items {o['ev_items']}  with line refs {o['ev_line_refs']}"
          f"  fabricated {o['ev_fabricated']}  names the decisive entity "
          f"{p(o['ev_supports'], o['ev_supports_n'])}")
    print("   per family:")
    for k, v in o["per_family"].items():
        print(f"     {k:32s} {v['ok']}/{v['n']}  {v['pred']}")


def regression():
    """v2.2 must not lose ground on the two sets v2.1 shipped with."""
    out = {}
    for path in ("v21_reference/fresh_v21.jsonl", "v21_reference/blind_v21.jsonl"):
        rows = list(load(path).values())
        ok = sev = 0
        bad = []
        for r in rows:
            d = t22.decide(r["log"])
            if d["verdict"] == r["expect"]["verdict"]:
                ok += 1
            else:
                bad.append((r["id"], r["expect"]["verdict"], d["verdict"], d["signals"]))
            if d["severity"] == r["expect"]["severity"]:
                sev += 1
        out[path] = {"n": len(rows), "verdict_ok": ok, "severity_ok": sev,
                     "disagreements": bad}
        print(f"\n== v2.2 regression on {path}: verdict {ok}/{len(rows)}, severity {sev}/{len(rows)}")
        for b in bad:
            print("   ", b)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", default="data/fresh22.jsonl")
    ap.add_argument("--labels", default="data/labels_v22.jsonl")
    ap.add_argument("--out", default="results/compare_v21_v22.json")
    a = ap.parse_args()
    cases, labels = load(a.cases), load(a.labels)
    assert set(cases) == set(labels)
    o21, r21 = evaluate(v21_decide, cases, labels)
    o22, r22 = evaluate(v22_decide, cases, labels)
    show("v2.1 (as delivered)", o21)
    show("v2.2 (candidate)", o22)
    print("\n== per-case disagreements (v2.1 / v2.2)")
    for x, y in zip(r21, r22):
        if x["pred"] != x["expect"] or y["pred"] != y["expect"]:
            print(f"  {x['id']:9s} {x['family']:30s} expect={x['expect']:9s} "
                  f"v21={x['pred']:9s} v22={y['pred']:9s}")
    reg = regression()
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump({"v21": o21, "v22": o22, "per_case_v21": r21, "per_case_v22": r22,
                   "regression": reg}, f, ensure_ascii=False, indent=1)
    print("\nwrote", a.out)


if __name__ == "__main__":
    main()
