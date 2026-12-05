#!/usr/bin/env bash
# One-command reproduction of the signature-robustness study.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Python: $(python3 --version)"
echo "[*] Installing Python requirements..."
python3 -m pip install -r requirements.txt

echo "[*] Running the study (40 variants, seed 1337)..."
python3 src/run_study.py -n 40 -s 1337

echo
echo "[*] Done. See:"
echo "      results/summary.txt     (headline numbers)"
echo "      results/metrics.csv     (per-file measurements)"
echo "      figures/*.png           (figures for the report)"
