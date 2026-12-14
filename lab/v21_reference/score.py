"""Score generation runs for the synthetic-log triage lab.

Reports accuracy, per-family accuracy, the confusion matrix, missed alerts, false alarms,
abstentions, severity match, and evidence fidelity. With --verify it also applies the
deterministic policy floor and the evidence check from signals.py, and reports overrides.

  python3 score.py --cases data/fresh_test.jsonl results/v1_noblock.jsonl
  python3 score.py --cases data/fresh_test.jsonl --verify results/v1_block.jsonl
  python3 score.py --cases data/fresh_test.jsonl --json results/*.jsonl > results/scores.json
"""
import argparse, json, re, sys
from collections import Counter, defaultdict

import signals as sig

V = sig.VERDICTS
VORDER = sig.V_ORDER


def parse_json(txt):
    if not isinstance(txt, str):
        return None
    i, j = txt.find("{"), txt.rfind("}")
    if i < 0 or j <= i:
        return None
    blob = txt[i:j + 1]
    try:
        return json.loads(blob)
    except Exception:
        try:
            return json.loads(blob.replace("،", ",").replace("“", '"').replace("”", '"'))
        except Exception:
            return None


def load(path):
    rows = {}
    for l in open(path, encoding="utf-8"):
        l = l.strip()
        if l:
            r = json.loads(l)
            rows[r["id"]] = r
    return rows


def score_run(path, cases, apply_verify, mode="floor"):
    gen = load(path)
    per_fam = defaultdict(lambda: {"n": 0, "ok": 0, "pred": Counter()})
    conf = Counter()
    n = valid = fields = vok = sok = 0
    ev_gt_hit = ev_gt_n = 0
    fabricated = unsupported = ev_items = 0
    overrides = fallbacks = 0
    hard_miss = soft_miss = hard_fp = soft_fp = 0
    abstain_normal = abstain_susp = 0
    rows_out = []
    for cid, c in cases.items():
        if cid not in gen:
            continue
        g = gen[cid]
        exp = c["expect"]
        n += 1
        obj = parse_json(g.get("gen"))
        rep = {}
        if apply_verify:
            f = sig.features(c["log"])
            obj, rep = sig.verify(obj, f, c["log"], mode=mode)
            if rep.get("override"):
                overrides += 1
            if rep.get("fallback"):
                fallbacks += 1
            for it in rep.get("fabricated", []):
                fabricated += 1
            for it in rep.get("unsupported", []):
                unsupported += 1
        tmpl = exp["template"]
        per_fam[tmpl]["n"] += 1
        if obj is not None:
            valid += 1
            if all(k in obj for k in sig.REQUIRED):
                fields += 1
            pv = str(obj.get("verdict", "")).strip()
            pv = pv if pv in VORDER else "غير حاسم"
            per_fam[tmpl]["pred"][pv] += 1
            conf[(exp["verdict"], pv)] += 1
            if pv == exp["verdict"]:
                vok += 1
                per_fam[tmpl]["ok"] += 1
            if str(obj.get("severity", "")).strip() == exp["severity"]:
                sok += 1
            if exp["verdict"] == "مشتبه" and pv == "طبيعي":
                hard_miss += 1
            if exp["verdict"] == "مشتبه" and pv == "غير حاسم":
                soft_miss += 1
            if exp["verdict"] == "طبيعي" and pv == "مشتبه":
                hard_fp += 1
            if exp["verdict"] == "طبيعي" and pv == "غير حاسم":
                soft_fp += 1
            if exp["verdict"] == "طبيعي" and pv == "غير حاسم":
                abstain_normal += 1
            if exp["verdict"] == "مشتبه" and pv == "غير حاسم":
                abstain_susp += 1
            evs = obj.get("evidence") or []
            ev_items += len(evs)
            keys = exp.get("evidence_keys") or []
            if keys:
                ev_gt_n += 1
                blob = json.dumps(obj, ensure_ascii=False)
                if all(k.split("=")[-1] in blob for k in keys):
                    ev_gt_hit += 1
        else:
            per_fam[tmpl]["pred"]["unparsed"] += 1
            conf[(exp["verdict"], "unparsed")] += 1
        rows_out.append({"id": cid, "template": tmpl, "expect": exp["verdict"],
                         "pred": (obj or {}).get("verdict", "unparsed"), "verify": rep})
    pct = lambda a, b: f"{a}/{b} ({100*a/b:.0f}%)" if b else "n/a"
    out = {"file": path, "n": n, "valid_json": valid, "all_fields": fields, "verdict_ok": vok,
           "severity_ok": sok, "hard_miss": hard_miss, "soft_miss": soft_miss,
           "hard_fp": hard_fp, "soft_fp": soft_fp, "abstain_on_normal": abstain_normal,
           "abstain_on_suspicious": abstain_susp, "evidence_gt_hit": ev_gt_hit, "evidence_gt_n": ev_gt_n,
           "fabricated": fabricated, "unsupported": unsupported, "evidence_items": ev_items,
           "overrides": overrides, "fallbacks": fallbacks,
           "per_family": {k: {"n": v["n"], "ok": v["ok"], "pred": dict(v["pred"])} for k, v in per_fam.items()},
           "confusion": {f"{a}->{b}": c for (a, b), c in conf.items()}}
    print(f"\n== {path}   (verify={apply_verify}, mode={mode})  n={n}")
    print(f"  valid_json        {pct(valid, n)}")
    print(f"  all_5_fields      {pct(fields, n)}")
    print(f"  verdict_match     {pct(vok, n)}")
    print(f"  severity_match    {pct(sok, n)}")
    print(f"  evidence_gt_cover {pct(ev_gt_hit, ev_gt_n)}   (all ground-truth tokens cited)")
    if apply_verify:
        print(f"  floor overrides   {overrides}   policy fallbacks {fallbacks}")
        print(f"  evidence: fabricated {fabricated}  unsupported {unsupported}  of {ev_items} items")
    print(f"  missed alerts     hard {hard_miss}  soft(abstain) {soft_miss}")
    print(f"  false alarms      hard {hard_fp}  soft(abstain) {soft_fp}")
    print("  per family:")
    for t, d in sorted(per_fam.items()):
        print(f"    {t:28s} {d['ok']}/{d['n']}  pred={dict(d['pred'])}")
    print("  confusion (expect->pred):")
    for (a, b), c in sorted(conf.items()):
        print(f"    {a:9s} -> {b:9s} {c}")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", required=True)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--mode", default="floor", choices=["floor", "strict"])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("paths", nargs="+")
    a = ap.parse_args()
    cases = load(a.cases)
    outs = [score_run(p, cases, a.verify, a.mode) for p in a.paths]
    if a.json:
        print(json.dumps(outs, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
