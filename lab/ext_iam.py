"""External, unlabelled benchmark: IAM-UEBA (CC BY 4.0) adapted to the lab log schema.

Source: Mayor Gallego et al., "IAM-UEBA Dataset", Zenodo, doi:10.5281/zenodo.22871318,
CC BY 4.0, anonymised tokens, no personal data, NO ground-truth attack labels.
Only the `login_portal` channel is used (real end-user authentication events).

What this measures: flag pressure on real telemetry, parser coverage, and which rules fire.
What it does NOT measure: detection accuracy. The dataset has no labels, so a flag is not a
false alarm and a quiet case is not a true negative. Numbers are reported as rates only.

  python3 ext_iam.py --csv /downloads/ext/prefix.csv --max-cases 600
"""
import argparse, csv, json, os, re, sys
from collections import Counter, defaultdict
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "v21_reference"))
import signals as s21                                    # noqa: E402
sys.path.insert(0, HERE)
import triage as t22                                     # noqa: E402

ACTION_MAP = {"log_in": "login_ok",
              "exceed_failed_password_limit": "login_fail",
              "request_password_reset": "reset_request"}
UNKNOWN = "مجهول"


_IPMAP = {}
_seen_lockout = set()


def _map_ip(tok):
    """<ip:N> is an anonymised token, not an address. Map each distinct token to a stable
    RFC 5737 documentation address so that both parsers see a valid, distinct address.
    No real address is implied or resolved."""
    tok = (tok or "").strip()
    if not tok:
        return "192.0.2.1"
    if tok not in _IPMAP:
        k = len(_IPMAP)
        _IPMAP[tok] = f"192.0.2.{k % 250 + 1}" if k < 250 else f"198.51.100.{k % 250 + 1}"
    return _IPMAP[tok]


def _clean(tok, default=UNKNOWN):
    tok = (tok or "").strip()
    if not tok:
        return default
    return re.sub(r"\s+", "_", tok)


def load_events(path, limit_rows=None, dedupe_lockouts=False):
    mapped, unmapped = Counter(), Counter()
    events = []
    with open(path, encoding="utf-8", newline="") as f:
        for i, row in enumerate(csv.DictReader(f)):
            if limit_rows and i >= limit_rows:
                break
            if row.get("event_source") != "login_portal":
                continue
            act = row.get("action", "")
            if act not in ACTION_MAP:
                unmapped[act] += 1
                continue
            if dedupe_lockouts and act == "exceed_failed_password_limit":
                key = (row.get("actor", ""), (row.get("timestamp") or "")[:13])
                if key in _seen_lockout:
                    unmapped["exceed_failed_password_limit(deduped)"] += 1
                    continue
                _seen_lockout.add(key)
            mapped[act] += 1
            ts = row.get("timestamp", "")
            try:
                t = datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")
            except ValueError:
                continue
            dev = f"{_clean(row.get('os_family'))}-{_clean(row.get('browser_family'))}"
            events.append({"t": t, "actor": row.get("actor", ""), "action": ACTION_MAP[act],
                           "device": dev, "city": _clean(row.get("geo_city")),
                           "ip": _map_ip(row.get("geo_ip"))})
    return events, mapped, unmapped


def build_user_day_cases(events, max_cases=400, split_frac=0.6):
    per = defaultdict(list)
    for e in events:
        per[e["actor"]].append(e)
    cases = []
    for actor, rows in sorted(per.items(), key=lambda kv: -len(kv[1])):
        rows.sort(key=lambda e: e["t"])
        cut = int(len(rows) * split_frac)
        if cut < 4 or len(rows) - cut < 2:
            continue
        rest = rows[cut:]
        by_day = defaultdict(list)
        for e in rest:
            by_day[e["t"].date()].append(e)
        for day, evs in sorted(by_day.items()):
            # a recency baseline, the way an MDM/IdP history would be supplied:
            # the devices this user used in the 180 days before the day under review.
            lo = evs[0]["t"] - __import__("datetime").timedelta(days=180)
            if (evs[0]["t"] - rows[0]["t"]).days < 30:
                continue                      # not enough history in the slice yet
            devs = sorted({e["device"] for e in rows if lo <= e["t"] < evs[0]["t"]})
            if not devs:
                continue
            head = f"history known_devices={','.join(devs)} window=180d completeness=complete"
            lines = [head]
            for e in evs[:6]:
                lines.append(f"{e['t'].strftime('%Y-%m-%d %H:%M')} {e['actor']} {e['ip']} "
                             f"{e['city']} {e['device']} {e['action']}")
            cases.append({"id": f"iam-{len(cases):04d}", "actor": actor, "day": str(day),
                          "log": "\n".join(lines),
                          "has_fail_event": any(e["action"] == "login_fail" for e in evs)})
            if len(cases) >= max_cases:
                return cases
    return cases


def build_ip_window_cases(events, max_cases=300, min_events=3, max_events=8):
    """A second view, closer to a real log excerpt: everything one address did in one hour,
    across users. This is the only view where a spraying pattern can be visible."""
    per_user = defaultdict(list)
    for e in events:
        per_user[e["actor"]].append(e)
    baseline = {}
    for actor, rows in per_user.items():
        rows.sort(key=lambda e: e["t"])
        cut = max(1, int(len(rows) * 0.6))
        baseline[actor] = sorted({e["device"] for e in rows[:cut]}) or [UNKNOWN]
    buckets = defaultdict(list)
    for e in events:
        buckets[(e["ip"], e["t"].strftime("%Y-%m-%d %H"))].append(e)
    cases = []
    for (ipv, hour), evs in sorted(buckets.items(), key=lambda kv: -len(kv[1])):
        if len(evs) < min_events or len({e["actor"] for e in evs}) < 2:
            continue
        evs.sort(key=lambda e: e["t"])
        actors = sorted({e["actor"] for e in evs})
        known = sorted({d for a in actors for d in baseline.get(a, [])})
        lines = [f"history known_devices={','.join(known)} window=90d completeness=complete"]
        for e in evs[:max_events]:
            lines.append(f"{e['t'].strftime('%Y-%m-%d %H:%M')} {e['actor']} {e['ip']} "
                         f"{e['city']} {e['device']} {e['action']}")
        cases.append({"id": f"iamip-{len(cases):04d}", "ip": ipv, "hour": hour,
                      "log": "\n".join(lines),
                      "has_fail_event": any(e["action"] == "login_fail" for e in evs)})
        if len(cases) >= max_cases:
            break
    return cases


def v21_decide(log):
    f = s21.features(log)
    out, _ = s21.verify(None, f, log, mode="strict")
    return out["verdict"], out["severity"], [s[0] for s in s21.signals(f)]


def v22_decide(log):
    d = t22.decide(log)
    return d["verdict"], d["severity"], [s["name"] for s in d["signals"]], d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="/downloads/ext/prefix.csv")
    ap.add_argument("--max-cases", type=int, default=600)
    ap.add_argument("--dedupe-lockouts", action="store_true",
                    help="keep only the first failed-limit event per user per hour "
                         "(sensitivity check: one source event already aggregates several failures)")
    ap.add_argument("--out", default="results/ext_iam.json")
    a = ap.parse_args()
    events, mapped, unmapped = load_events(a.csv, dedupe_lockouts=a.dedupe_lockouts)
    print("dedupe_lockouts:", a.dedupe_lockouts)
    print(f"login_portal events mapped: {sum(mapped.values())} {dict(mapped)}")
    print(f"unmapped actions: {dict(unmapped)}")
    res = {}
    views = {"user_day": build_user_day_cases(events, min(400, a.max_cases)),
             "ip_hour": build_ip_window_cases(events, 300)}
    for view, cases in views.items():
        print(f"\n##### view={view}: {len(cases)} cases")
        with open(f"data/ext_iam_cases_{view}.jsonl", "w", encoding="utf-8") as f:
            for c in cases:
                f.write(json.dumps(c, ensure_ascii=False) + "\n")
        res[view] = _run_view(view, cases)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump({"source": {"name": "IAM-UEBA", "doi": "10.5281/zenodo.22871318",
                              "license": "CC BY 4.0", "labels": "none",
                              "file": os.path.basename(a.csv),
                              "note": "IP tokens mapped to RFC 5737 documentation addresses; "
                                      "no real address implied"},
                   "results": res}, f, ensure_ascii=False, indent=1)
    print("\nwrote", a.out)


def _run_view(view, cases):
    res = {}
    for name, fn in (("v2.1", v21_decide), ("v2.2", v22_decide)):
        dist, rules, evok, evn = Counter(), Counter(), 0, 0
        by_fail = defaultdict(Counter)
        for c in cases:
            out = fn(c["log"])
            verdict, sev, sigs = out[0], out[1], out[2]
            dist[verdict] += 1
            for s in sigs:
                rules[s] += 1
            by_fail["has_fail_event" if c["has_fail_event"] else "no_fail_event"][verdict] += 1
            if name == "v2.2":
                chk = out[3]["evidence_check"]
                evn += 1
                evok += 1 if chk["ok"] else 0
        res[name] = {"n": len(cases), "verdicts": dict(dist), "signals": dict(rules),
                     "by_fail_event": {k: dict(v) for k, v in by_fail.items()}}
        if name == "v2.2":
            res[name]["evidence_check_ok"] = f"{evok}/{evn}"
        print(f"\n== {name} on {len(cases)} cases ({view})")
        print("   verdicts:", dict(dist))
        print("   top signals:", dict(rules.most_common(10)))
        for k, v in by_fail.items():
            print(f"   {k}: {dict(v)}")
        if name == "v2.2":
            print(f"   evidence check ok: {evok}/{evn}")
    return res


if __name__ == "__main__":
    main()
