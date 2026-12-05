#!/usr/bin/env python3
"""Static signature coverage analysis of Experiment A text artifacts."""

import csv
import hashlib
from collections import Counter
from pathlib import Path

import yara

ROOT = Path(__file__).resolve().parents[2]
INPUT_DIR = ROOT / "results/experiment_a"
RULE_FILE = ROOT / "rules/experiment_a_text.yar"
OUTPUT_CSV = INPUT_DIR / "static_scan.csv"
OUTPUT_SUMMARY = INPUT_DIR / "static_scan_summary.txt"


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    rules = yara.compile(filepath=str(RULE_FILE))
    files = sorted(INPUT_DIR.glob("case_*.txt"))

    if len(files) != 10:
        raise ValueError("Expected exactly 10 generated text artifacts")

    records = []
    match_counts = Counter()
    hashes = set()

    for path in files:
        matches = sorted(match.rule for match in rules.match(str(path)))
        digest = sha256_file(path)
        hashes.add(digest)

        for match in matches:
            match_counts[match] += 1

        records.append({
            "file": path.name,
            "size_bytes": path.stat().st_size,
            "sha256": digest,
            "yara_matches": ";".join(matches) if matches else "NONE",
        })

    with OUTPUT_CSV.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(records[0].keys()))
        writer.writeheader()
        writer.writerows(records)

    lines = [
        "EXPERIMENT A - STATIC SIGNATURE ANALYSIS",
        "========================================",
        "Artifacts scanned: {}".format(len(files)),
        "Unique SHA-256 hashes: {}".format(len(hashes)),
        "Duplicate artifacts: {}".format(len(files) - len(hashes)),
        "",
        "YARA signature coverage:",
    ]

    for rule in ("ExperimentA_Exact_Phrase",
                 "ExperimentA_Telemetry_Keywords"):
        count = match_counts[rule]
        lines.append("{}: {}/{} ({:.1f}%)".format(
            rule, count, len(files), count * 100.0 / len(files)
        ))

    lines.extend([
        "",
        "Interpretation:",
        "These are benign text artifacts, not malware samples.",
        "Results measure signature matching coverage only.",
        "They do not establish malware detection accuracy.",
    ])

    OUTPUT_SUMMARY.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("\n".join(lines))
    print("\nCSV:", OUTPUT_CSV)
    print("Summary:", OUTPUT_SUMMARY)


if __name__ == "__main__":
    main()
