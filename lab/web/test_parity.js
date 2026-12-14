/* Parity test: the browser engine must produce the same decision as triage.py
   on every bundled log (50 fresh + 2 robustness; the external-derived set is not redistributed). */
const fs = require("fs");
const path = require("path");
const T = require("./triage.js");
const rows = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "results", "parity_py.json"), "utf8"));
let bad = 0;
const diffs = [];
for (const r of rows) {
  const d = T.decide(r.log);
  const sigs = d.signals.map(s => s.name).sort();
  const refs = d.evidence.map(e => e.refs.join(","));
  const pyRefs = r.refs.map(x => x.join(","));
  const checks = [
    ["verdict", d.verdict, r.verdict],
    ["severity", d.severity, r.severity],
    ["signals", sigs.join("|"), r.signals.join("|")],
    ["refs", refs.join("|"), pyRefs.join("|")],
    ["uncertainty", d.uncertainty, r.uncertainty],
    ["abstain", String(d.abstain_reason), String(r.abstain)],
  ];
  for (const [what, js, py] of checks) {
    if (js !== py) { bad++; diffs.push({ id: r.id, what, js, py }); }
  }
}
console.log(`parity cases: ${rows.length}  mismatches: ${bad}`);
for (const d of diffs.slice(0, 12)) console.log(" ", JSON.stringify(d).slice(0, 300));
process.exit(bad ? 1 : 0);
