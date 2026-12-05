# Lab Setup Guide

This study is **entirely benign**. No malware, no networking, no destructive
action is produced or run at any point. The "samples" are reformatted copies
of a harmless Python script that reads a file, hashes it, and writes a marker
file. Even so, do the work in a clean, isolated, snapshotted VM — it keeps the
result reproducible and your results clean of anything from other projects.

## 1. Which VM to use — not your existing malware VM

Do **not** run this on the DMZ analysis VM that already holds live ransomware
and other samples, and never run anything without a snapshot. Reasons:

- **Clean variable.** A publishable measurement needs one controlled input.
  A machine with other samples, tools and leftovers on it makes "what produced
  this number?" unanswerable.
- **No cross-contamination.** You don't want this study's files mixed with real
  samples, or a real sample's artefacts leaking into your figures.
- **Reproducibility.** Anyone re-running your repo should get your numbers on a
  fresh machine, not on your personal lab image.

Spin up a **fresh, minimal Linux VM** for this project only.

## 2. VM specifications

| Setting        | Recommended                                        |
|----------------|----------------------------------------------------|
| Hypervisor     | VirtualBox / VMware / KVM (any)                    |
| Guest OS       | Ubuntu 22.04 or 24.04 LTS (Server or Desktop)     |
| vCPU           | 2                                                  |
| RAM            | 4 GB                                               |
| Disk           | 20 GB                                              |
| Network        | NAT for the one-time install, then **disable** it  |
| Shared folders | Off (copy the repo in via the ISO/clipboard or git clone once) |

The pipeline is light; 2 vCPU / 4 GB is plenty.

## 3. Snapshot workflow (do this first)

1. Install the OS and bring it up to date.
2. Install the dependencies (section 4).
3. **Take a snapshot now** and name it `clean-baseline`.
4. Run the study. If anything gets messy, revert to `clean-baseline`.
5. Take a second snapshot `study-done` once you have your results, so the exact
   state that produced your figures is preserved for your defence.

In VirtualBox: *Machine → Take Snapshot*. In VMware: *VM → Snapshot → Take
Snapshot*. In KVM/virt-manager: *View → Snapshots → +*.

## 4. Install dependencies

```bash
# System packages (YARA engine, strace for the production tracer,
# and the optional ssdeep + ClamAV used for the extra columns)
sudo apt-get update
sudo apt-get install -y python3 python3-pip git yara strace \
                        libfuzzy-dev ssdeep clamav

# Optional: refresh ClamAV's signature database once (needs network)
sudo freshclam || true

# Python packages
python3 -m pip install -r requirements.txt
# Optional fuzzy-hash column (needs libfuzzy-dev, installed above):
python3 -m pip install ssdeep
```

After this one-time install, you can **disable the VM's network** and take the
`clean-baseline` snapshot — the study runs fully offline.

## 5. Run

```bash
git clone <your-repo-url> signature-robustness-study   # or copy the folder in
cd signature-robustness-study
bash run.sh
```

Outputs:

- `results/summary.txt` — the headline numbers.
- `results/metrics.csv` — one row per file, every measurement.
- `figures/*.png` — the three figures used in the report.

## 6. Notes on ssdeep and ClamAV

- If `ssdeep` is not installed, the pipeline still runs; the `ssdeep_score`
  column is simply left blank and TLSH is used as the fuzzy-hash measure.
- If `clamscan` is not on `PATH`, the `clamav` column reads `unavailable`.
  With ClamAV installed, every benign variant is expected to come back
  `clean` — it is included so the pipeline matches a real lab where a
  conventional AV engine sits alongside YARA in the static-detection baseline.
