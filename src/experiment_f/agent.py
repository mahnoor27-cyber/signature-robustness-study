#!/usr/bin/env python3
"""Bounded benign simulator with predefined runtime behaviour profiles."""

from pathlib import Path
from datetime import datetime, timezone
import json

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "sample" / "benign_sample.py"

PROFILES = {
    "baseline",
    "file_burst",
    "metadata_survey",
    "audit_heavy",
}


def execute_profile(profile, workspace, iteration):
    if profile not in PROFILES:
        raise ValueError("Profile not permitted: " + str(profile))

    workspace = Path(workspace)
    run_dir = workspace / ("iteration_{:02d}".format(iteration))
    run_dir.mkdir(parents=True, exist_ok=True)

    events = []

    def record(operation, path):
        events.append({
            "operation": operation,
            "path": str(path),
        })

    if profile == "baseline":
        data = SAMPLE.read_bytes()
        record("READ", SAMPLE.name)

        marker = run_dir / "baseline_marker.txt"
        marker.write_text(
            "Benign baseline simulation\n",
            encoding="utf-8",
        )
        record("WRITE", marker.name)

    elif profile == "file_burst":
        # A bounded burst of harmless synthetic file activity.
        for index in range(6):
            path = run_dir / "sample_{:02d}.txt".format(index)
            path.write_text(
                "Synthetic test data {}\n".format(index),
                encoding="utf-8",
            )
            record("WRITE", path.name)

        for index in range(3):
            source = run_dir / "sample_{:02d}.txt".format(index)
            target = run_dir / "sample_{:02d}.reviewed".format(index)
            source.rename(target)
            record("RENAME", source.name + " -> " + target.name)

    elif profile == "metadata_survey":
        # Inspect only the fixed benign input and its metadata.
        stat = SAMPLE.stat()
        details = {
            "name": SAMPLE.name,
            "size_bytes": stat.st_size,
            "modified_utc": datetime.fromtimestamp(
                stat.st_mtime, timezone.utc
            ).isoformat(),
        }
        record("STAT", SAMPLE.name)

        entries = sorted(p.name for p in SAMPLE.parent.iterdir())
        record("ENUMERATE", "sample_directory")

        output = run_dir / "metadata_report.json"
        output.write_text(
            json.dumps({"sample": details, "entries": entries}, indent=2),
            encoding="utf-8",
        )
        record("WRITE", output.name)

    elif profile == "audit_heavy":
        audit = run_dir / "simulation_audit.log"
        for index in range(6):
            entry = "{} event={}\n".format(
                datetime.now(timezone.utc).isoformat(),
                index + 1,
            )
            with audit.open("a", encoding="utf-8") as handle:
                handle.write(entry)
            record("APPEND", audit.name)

    return {
        "profile": profile,
        "iteration": iteration,
        "event_count": len(events),
        "events": events,
    }
