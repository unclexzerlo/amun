#!/usr/bin/env python3
"""Tests for the Amun Coder review agent. Run: python3 test_agent.py"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import agent as A

FAIL = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (("  " + str(detail)) if detail and not cond else ""))
    if not cond:
        FAIL.append(name)


def main():
    src = open(os.path.join(HERE, "agent.py"), encoding="utf-8").read()
    check("no network in the agent", "socket" not in src and "urllib" not in src
          and "requests" not in src)
    check("no shell in the agent", "subprocess" not in src and "os.system" not in src)
    import re
    # model.eval() is torch's inference switch, not evaluation of data
    check("no eval/exec of model output",
          not re.search(r"(?<!\.)\beval\s*\(", src) and not re.search(r"\bexec\s*\(", src))

    check("unknown project refused", _refused(lambda: A.project_dir("../etc")))
    check("allowlist is bounded", all(len(A.allowlisted_files(p)) <= A.MAX_FILES
                                      for p in A.PROJECTS))
    check("path escape refused", _refused(lambda: A.read_numbered("beta", "../../etc/passwd")))
    check("non-code file not in allowlist",
          "checks.jsonl" not in A.allowlisted_files("beta"))

    lines = A.read_numbered("beta", "h06_unsafe_deser.py")
    ok, why = A.verify({"line": 4, "quote": lines[3].strip()}, lines)
    check("true citation accepted", ok, why)
    ok, why = A.verify({"line": 12, "quote": "anything"}, lines)
    check("line beyond the file rejected", not ok)
    ok, why = A.verify({"line": 1, "quote": "this text is not in the file"}, lines)
    check("invented quote rejected", not ok)
    ok, why = A.verify({"line": 0, "quote": "x"}, lines)
    check("line zero rejected", not ok)

    res = A.run("beta", A.stub_review, "stub")
    check("stub run covers every allowlisted file",
          len(res["files"]) == len(A.allowlisted_files("beta")))
    check("stub findings are all verified",
          all(f["status"] in ("accepted", "clean") for f in res["files"]),
          [f["status"] for f in res["files"]])
    rep = A.report_ar(res)
    for h in ("تقرير مراجعة دفاعية", "ما لا يقوله هذا التقرير"):
        check("arabic report section: " + h, h in rep)
    check("report lists rejected citations when present",
          "مرفوضة" in A.report_ar({"project": "x", "runner": "y", "files": [
              {"file": "a.py", "status": "citation_rejected",
               "citation": {"why": "الاقتباس غير موجود"}, "issue": "x", "severity": "high",
               "fix": "f", "uncertainty": "", "lines": 3}]}))

    # the recorded model runs must stay honest: every cited line is inside the file
    for name in ("beta_base.json", "beta_lora.json", "gamma_base.json", "gamma_lora.json"):
        p = os.path.join(HERE, "results", name)
        if not os.path.exists(p):
            continue
        r = json.load(open(p, encoding="utf-8"))
        bad = [f for f in r["files"] if f["status"] == "accepted"
               and f["citation"]["verified"] is not True]
        check("recorded run has no unverified accepted finding: " + name, not bad)

    print("\n17 checks, %d failed" % len(FAIL))
    return 1 if FAIL else 0


def _refused(fn):
    try:
        fn()
        return False
    except A.Refused:
        return True


if __name__ == "__main__":
    sys.exit(main())
