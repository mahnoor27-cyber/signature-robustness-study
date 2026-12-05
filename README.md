# Signature Robustness Study

**Measuring the fragility of byte- and signature-level identity under benign
code change, and the invariance of behaviour-based detection.**

A small, fully reproducible research harness for a Wireless Security / malware
detection assignment. It takes one **benign** Python program, produces many
behaviourally-identical variants using only ordinary developer transformations
(formatters, comment/docstring normalisation, function reordering, AST
round-trip), and measures how different detection methods recognise those
variants as "the same known program".

> ### Scope and ethics
> This project is **strictly benign and defensive**. It contains **no malware**,
> no obfuscation/evasion engine, no networking, no persistence, and nothing
> destructive. The baseline "sample" only reads a file, hashes it, and writes a
> marker file. All transformations are standard, legitimate code edits. The
> study measures *detector robustness*, not how to evade anything.

## What it shows

Over 40 benign variants of the baseline (seed `1337`):

| Detection method | Recognises the variants as the known sample |
|---|---|
| Exact SHA-256 identity | **0 %** |
| YARA exact-identity rule | **0 %** |
| YARA signature keyed on docstring prose (brittle) | **75 %** |
| YARA signature keyed on functional tokens (robust) | **100 %** |
| Behaviour-based detector (file-operation sequence) | **100 %** |

All 41 files (original + 40 variants) are byte-distinct; every variant
reproduces the original's exact output. TLSH distance to the original ranges
from 20 to 202 (mean ~78), so the variants really are structurally different —
exact hashing just cannot see that they are the same program, while behaviour
can.

![Recognition rate by method](figures/fig1_recognition_rate.png)

The takeaway: **robustness is a property of what a detector keys on.** Byte
identity and prose-based signatures break under ordinary edits; a detector that
keys on an invariant (here, the ordered file-operation sequence) does not.

## Repository layout

```
signature-robustness-study/
├── sample/benign_sample.py        # the benign baseline program
├── src/
│   ├── variant_generator.py       # benign transformations -> variants
│   ├── analysis.py                # SHA-256, TLSH, ssdeep, entropy
│   ├── static_scan.py             # YARA (3 tiers) + optional ClamAV
│   ├── behavior_trace_runner.py   # audit-hook file-op tracer (subprocess)
│   ├── behavioral_detector.py     # behavioural signature + match
│   └── run_study.py               # orchestrator: measures + plots
├── rules/benign_sample.yar        # YARA rules (robust vs brittle tiers)
├── docs/
│   ├── LAB_SETUP.md               # VM specs, isolation, snapshot, install
│   └── METHODOLOGY.md             # design, result, threats to validity
├── results/                       # metrics.csv, summary.{txt,json}
├── figures/                       # fig1..fig3 PNGs for the report
├── requirements.txt
├── run.sh                         # one-command reproduction
└── LICENSE
```

## Quick start

```bash
python3 -m pip install -r requirements.txt
python3 src/run_study.py -n 40 -s 1337
# or simply:
bash run.sh
```

See [`docs/LAB_SETUP.md`](docs/LAB_SETUP.md) for a clean VM setup (and why not to
run it on an existing malware-analysis VM), and
[`docs/METHODOLOGY.md`](docs/METHODOLOGY.md) for the full design and limitations.

## Reproducibility

Everything is deterministic from the `--seed`. `results/metrics.csv` is the full
per-file measurement table; `results/summary.json` holds the headline numbers.
`ssdeep` and `ClamAV` are optional — the study runs without them (TLSH is the
primary fuzzy-hash measure and YARA the primary signature engine).

## Author

Mahnoor — Reg. ID 232083 — BS-CYS-EV-7A — Department of Cyber Security,
Air University, Islamabad. Course instructor: Sir Moeez.
