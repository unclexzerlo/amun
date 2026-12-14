# Amun 1.0

An offline, read-only lab in two parts: a log-triage engine for synthetic login logs, and a
guided code reviewer that checks every claim a small language model makes against the file it
was given. Nothing here opens a socket, runs a shell command, or touches a real system.

## Read this first

- **Every log line is synthetic.** No production logs, no real users, no real IP addresses
  (documentation ranges only: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- **The code under `coder/` is deliberately vulnerable and inert.** Those files are fixtures
  written to be reviewed, not programs to run. Do not execute them. See `SECURITY.md`.
- **The gain came from rules, not from a model.** The 0.5B reviewer this project was built to
  test did not work. On 16 held-out items it named the right line 0 times out of 9 defective
  files, at every training checkpoint. On the lab's own sets the model alone scored 8/16 and
  4/16, where the rule engine scores 50/50 on the 50 new cases.
- **50/50 is internal consistency, not generalization.** One person wrote the policy, the
  labels and the engine, so that number measures whether the document matches the code. It is
  50 cases, a count rather than a benchmark.
- The source documentation inside `lab/` and `coder/` is in Arabic (`README_AR.md`, verdict and
  severity labels). This file is the English entry point.

## Layout

| path | what |
|---|---|
| `lab/` | Amun 1.0 v2.2: the log-triage engine (`triage.py`), a JavaScript port (`web/triage.js`), the labeling policy, 50 synthetic cases with hand-written labels, the v2.1 reference code it is compared against, tests, and every result file |
| `coder/` | Amun Coder 1.0: a controller-driven reviewer that reads one bundled file at a time, gets JSON from a 0.5B model, and accepts a finding only if the cited line exists and the quote is really on it |
| `notebooks/` | the Colab notebook that trained and evaluated the LoRA adapter, outputs included |
| `LICENSE`, `NOTICE` | Apache-2.0, plus Qwen and IAM-UEBA attribution |

## Part 1: log triage (`lab/`)

Input is one user-day of a login log:

```
history known_devices=iPhone,Android,Linux-Firefox window=90d completeness=complete
2026-01-02 09:05 ramy.fikry 192.0.2.215 كفر الشيخ Lab-Shared-PC login_ok mfa=1
2026-01-02 09:15 sherif.amin 192.0.2.215 كفر الشيخ Lab-Shared-PC login_ok mfa=1
```

Output is a structured report: a verdict (`طبيعي` normal, `غير حاسم` inconclusive,
`مشتبه` suspicious), a severity, evidence items that each carry the log line numbers they came
from, a reason for any uncertainty, and defensive next steps. The verdict is produced by
deterministic rules in `triage.py`. No model sits in the decision path; the model's own answers
are measured separately.

### What v2.2 changed

v2.1 had ten measurable defects, among them: it looked only at `devices[1:]`, so a single
unseen device was invisible; log order decided the verdict; `reset` followed by any login was
read as takeover; one mistyped password was treated as a signal; a shared office terminal
counted as a new device; a stale history window was read as "unavailable"; and evidence values
were printed without the line they came from. v2.2 classifies every device in any position,
keeps hard signals independent of device state, and lets abstention happen only when the sole
anomaly is device or metadata quality. The full table is in `lab/README_AR.md` section 2.

### Results on 50 new cases

Labels were written by hand, case by case from the log alone, before any engine ran. The
timestamps and hashes of the policy, cases and labels are recorded in `lab/PROVENANCE.txt`.

| measure | v2.1 as delivered | v2.2 |
|---|---|---|
| verdict match | 25/50 (50%) | 50/50 (100%) |
| severity match | 25/50 (50%) | 50/50 (100%) |
| hard misses (suspicious → normal) | 3 | 0 |
| soft misses (suspicious → inconclusive) | 3 | 0 |
| hard false alarms (normal → suspicious) | 3 | 0 |
| soft false alarms (normal → inconclusive) | 1 | 0 |
| correct abstention, of 16 cases that should be inconclusive | 1/16 | 16/16 |
| missing abstention | 15 | 0 |
| overcalled on an inconclusive case | 0 | 0 |
| right uncertainty reason, of 16 | 0/16 (0%) | 16/16 (100%) |
| evidence items | 173 | 83 |
| evidence items carrying log line numbers | 0 | 83 |
| fabricated evidence items | 0 | 0 |
| evidence names the entity that moved the verdict | 19/19 | 33/33 |

No regression on v2.1's own two sets: `fresh_v21` 16/16 and `blind_v21` 16/16 for both
versions, so the improvement on new cases did not come from weakening what already worked.
Two robustness cases were added after the first engine run (empty geo fields, which must not be
read as a city change) and are reported separately: v2.1 0/2, v2.2 2/2.

### External check: IAM-UEBA, no labels

One published dataset was used to see how the engine behaves on real (anonymized) login events.
It carries no attack labels, so these are alert rates, not accuracy.

| view | v2.1 | v2.2 |
|---|---|---|
| per user-day, 400 cases | normal 389 · inconclusive 10 · suspicious 1 | normal 387 · inconclusive 11 · suspicious 2 |
| per IP-hour across users, 300 cases | normal 210 · suspicious 31 · inconclusive 59 | normal 243 · suspicious 32 · inconclusive 25 |
| per IP-hour, consecutive lock events merged (sensitivity) | normal 226 · suspicious 6 · inconclusive 68 | normal 300 |

Honest reading: the user-day view is low and close for both versions (about 3% inconclusive,
0.5% suspicious). The IP-hour view is dominated by one rule, because each
`exceed_failed_password_limit` event in the source merges several failed attempts, so a burst
looks longer than it was. Merging consecutive lock events per user and hour silences the v2.2
IP-hour view entirely. The noise is in the source's event granularity, not only in the rule, and
that is a limit worth knowing before any real use.

### Python and JavaScript parity

`web/triage.js` is a port of the same engine for a browser page. `web/test_parity.js` replays
the 52 bundled cases against the Python output in `results/parity_py.json` and compares verdict,
severity, signals, line references, uncertainty text and abstention reason. Current result: 52
cases, 0 mismatches.

### Caveats

- **Circularity.** Policy, labels and engine were written by one person. 50/50 means the code
  matches the document, not that it generalizes to real logs.
- **Near and far cities are a fixed list** in the engine, not a distance calculation. On
  English-language data the far-city rules never fire, which is visible in the external check.
- **50 cases.** The gap from 25 to 50 is large enough to be real; small differences between
  versions are not.
- **The external converter drops events**: 1261 of 16661 events in the slice used were not
  converted.
- **No independent second labeler.** One label amendment was made before any engine run and is
  recorded with its reason in `PROVENANCE.txt`.
- **Nothing is acted on.** Every step is text for a human to review.

## Part 2: Amun Coder (`coder/`)

A guided, read-only review agent. The controller opens one registered project (`alpha`, `beta`,
`gamma`; no free paths), builds an allowlist of code files, numbers the lines, and sends one
file at a time to the model. The model answers in JSON with the defect, severity, line number,
an exact quote, a fix, and what it cannot decide. A finding is accepted only if that line exists
in the file and the quoted text is really on it; a rejected citation is listed in the report and
never presented as evidence. Output is an Arabic report. No writes, no network, no shell, no
execution of any snippet, no targets outside the bundled projects.

### Results

`beta`, 7 files: 5 with a known defect, 2 clean and never trained on.

| runner | accepted findings | rejected citations | clean files left alone | invalid JSON |
|---|---|---|---|---|
| text rules (baseline) | 5 | 0 | 2 | 0 |
| Qwen2.5-Coder-0.5B base | 0 | 5 | 0 | 2 |
| + LoRA, 40 steps | 0 | 7 | 0 | 0 |

`gamma`, 4 files with two defect categories the adapter never saw (unexpected privilege,
unauthorized persistence):

| runner | accepted findings | rejected citations | clean files left alone | invalid JSON |
|---|---|---|---|---|
| text rules (baseline) | 2 | 0 | 2 | 0 |
| Qwen2.5-Coder-0.5B base | 0 | 3 | 0 | 1 |
| + LoRA, 40 steps | 0 | 4 | 0 | 0 |

The same run in the notebook, 16 held-out items (9 defective, 4 clean, 3 ambiguous), evaluated
at checkpoints 0, 20, 40, 60, 80, 100, 120 and 160 training steps: the correct line 0 of 9 at
every checkpoint, the correct category 0 of 9, the correct severity 0 of 9. What did improve is
format: well-formed JSON went from 4/16 before training to 16/16 from step 20 on, and the clean
files were left alone 4/4 from step 20 on.

Measured on one CPU, 1993 MB of memory, no GPU: 14.4 tokens/s generation, 1422 MB peak at
inference; one training step at 256 tokens 1.6 s, 1828 MB peak at training (the machine's
ceiling); 40 steps in about 65 s, loss 3.35 to 0.50; 1,081,344 trainable LoRA parameters, 0.22%
of 495M. The lab's own adapter attempt measured 39 s per step, so the lab weights were never
retrained and are the v1 weights.

Honest reading:

- A 0.5B model does not ground a citation in these files. It names "line 12" in a four-line
  file, or quotes text that is not there. All the credit for zero bad findings goes to the
  verifier, not the model.
- LoRA on 40 steps and 5 pairs fixed the output shape (no invalid JSON) and moved the defect
  names closer (`pickle`, `verify`, `logger`, `cron`). It did not fix grounding: every citation
  was still rejected.
- Simple text rules beat the model on this set. That is a limit of the set: the patterns are
  plain, so rules saturate it. It does not generalize to real code.
- The corpus is 12 snippets written by the same person who wrote the engine, so the evaluation
  is internal.

## What is not in this release

- **Both experimental LoRA adapters are excluded.** `lab/runs/pilot/adapter/` and
  `coder/adapter_lora/` keep only their `adapter_config.json`; the two
  `adapter_model.safetensors` files (4.35 MB each) are not part of this release. Base models:
  `Qwen/Qwen2.5-0.5B-Instruct` and `Qwen/Qwen2.5-Coder-0.5B-Instruct`, both Apache-2.0.
- **No base model weights.** The `model/` directory the coder expects is about 1 GB and must be
  downloaded from Hugging Face.
- **No IAM-UEBA records.** The case files derived from that dataset are not redistributed; only
  aggregate counts in `lab/results/ext_iam*.json`, the attribution in `lab/data/EXTERNAL_DATA.md`,
  and the converter `lab/ext_iam.py`, which needs you to download the source yourself.
- **No zip bundles.** This is the unpacked source.

## Running the tests

The lab needs Python 3.9+ and nothing outside the standard library. The parity test needs node.
The model runs need torch, transformers and peft, and a base model download.

```bash
cd lab
python3 harness/test_boundaries_v22.py   # 16 boundary checks: no network, no shell, no writes, injection handled as data
python3 score22.py                       # v2.1 against v2.2 on the 50 cases, plus the regression
python3 triage.py --id f22-014           # one case report
python3 make_readme.py                   # rebuilds README_AR.md from the result files

cd web
node test_parity.js                      # 52 cases, Python and JavaScript engines compared

cd ../../coder
python3 test_agent.py                    # 17 boundary and verification checks
python3 agent.py --project beta --stub   # rules baseline, no model needed
```

Current state of those runs: 16 checks 0 failed, 52 parity cases 0 mismatches, 17 checks 0
failed, and `score22.py` reproduces 25/50 for v2.1 and 50/50 for v2.2.

## Provenance

`lab/PROVENANCE.txt` records the sha256 of the labeling policy, the case files and the labels,
with the one pre-run label amendment and its reason. `lab/make_readme.py` regenerates the Arabic
lab README from the result files rather than from memory.

## Licence

Apache License 2.0, see `LICENSE`. Third-party attribution is in `NOTICE`.

---

One person's research, built on 13 December 2026. Not a product, not a benchmark, not a security
control.
