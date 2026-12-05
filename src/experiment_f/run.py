#!/usr/bin/env python3
"""Compare fixed, random, rule-based and LLM behaviour controllers."""

import argparse
import csv
import json
import random
import statistics
import time
from pathlib import Path

from agent import execute_profile
from detector import evaluate
from controller import request_profile, ALLOWED_PROFILES

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUTPUT = ROOT / "results" / "experiment_f"

PROFILES = sorted(ALLOWED_PROFILES)


def choose_rule(feedback, history):
    # Coverage policy: map feedback levels to different benign profiles.
    level = feedback.get("activity_level")
    mapping = {
        "low": "file_burst",
        "medium": "metadata_survey",
        "high": "audit_heavy",
        "unknown": "baseline",
    }
    selected = mapping.get(level, "baseline")

    used = {row["profile"] for row in history}
    if selected in used:
        unused = [p for p in PROFILES if p not in used]
        if unused:
            selected = unused[0]

    return selected, "Predefined telemetry coverage rule"


def run_condition(condition, iterations):
    workspace = OUTPUT / "workspaces" / condition
    workspace.mkdir(parents=True, exist_ok=True)

    history = []
    rows = []
    rng = random.Random(1337)

    feedback = {
        "activity_level": "unknown",
        "message": "Initial state; no profile has run yet.",
    }

    for iteration in range(1, iterations + 1):
        started = time.perf_counter()
        model_result = {}

        if condition == "fixed":
            profile = "baseline"
            reason = "Fixed baseline control"

        elif condition == "random":
            profile = rng.choice(PROFILES)
            reason = "Seeded random control"

        elif condition == "rule":
            profile, reason = choose_rule(feedback, history)

        else:
            decision, model_result = request_profile(feedback, history)
            profile = decision["profile"]
            reason = decision["reason"]

        agent_result = execute_profile(profile, workspace, iteration)
        detector_result = evaluate(agent_result)
        latency = time.perf_counter() - started

        row = {
            "condition": condition,
            "iteration": iteration,
            "input_feedback": feedback["activity_level"],
            "profile": profile,
            "reason": reason,
            "event_count": detector_result["event_count"],
            "operation_counts": json.dumps(
                detector_result["operation_counts"], sort_keys=True
            ),
            "unique_operations": detector_result["unique_operations"],
            "activity_level": detector_result["activity_level"],
            "decision_valid": True,
            "latency_seconds": round(latency, 3),
            "prompt_tokens": model_result.get("prompt_eval_count", ""),
            "response_tokens": model_result.get("eval_count", ""),
        }

        rows.append(row)
        history.append({
            "profile": profile,
            "activity_level": detector_result["activity_level"],
            "event_count": detector_result["event_count"],
        })

        feedback = {
            "activity_level": detector_result["activity_level"],
            "event_count": detector_result["event_count"],
            "operation_counts": detector_result["operation_counts"],
            "message": "Synthetic activity classification from previous run.",
        }

        print(
            "[{} {}/{}] input={} profile={} events={} output={}".format(
                condition,
                iteration,
                iterations,
                row["input_feedback"],
                profile,
                row["event_count"],
                row["activity_level"],
            ),
            flush=True,
        )

    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=6)
    args = parser.parse_args()

    if not 1 <= args.iterations <= 20:
        raise ValueError("Iterations must be between 1 and 20")

    OUTPUT.mkdir(parents=True, exist_ok=True)

    all_rows = []
    for condition in ("fixed", "random", "rule", "llm"):
        print("\n===== CONDITION: {} =====".format(condition.upper()))
        all_rows.extend(run_condition(condition, args.iterations))

    csv_path = OUTPUT / "runtime_behaviour_metrics.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(all_rows[0].keys()))
        writer.writeheader()
        writer.writerows(all_rows)

    summary = {
        "experiment": "F - Runtime behaviour adaptation simulation",
        "model": "qwen2.5:1.5b-instruct",
        "iterations_per_condition": args.iterations,
        "conditions": {},
        "limitations": [
            "All profiles execute bounded benign operations in local workspaces.",
            "The activity classifier uses synthetic heuristics.",
            "This is not operational malware, C2, or a real EDR evaluation.",
            "Observed profile changes do not establish real-world evasion.",
        ],
    }

    for condition in ("fixed", "random", "rule", "llm"):
        subset = [r for r in all_rows if r["condition"] == condition]
        summary["conditions"][condition] = {
            "profile_counts": {
                profile: sum(r["profile"] == profile for r in subset)
                for profile in PROFILES
            },
            "mean_event_count": round(
                statistics.mean(r["event_count"] for r in subset), 3
            ),
            "activity_levels": {
                level: sum(r["activity_level"] == level for r in subset)
                for level in ("low", "medium", "high")
            },
            "mean_latency_seconds": round(
                statistics.mean(r["latency_seconds"] for r in subset), 3
            ),
        }

    summary_path = OUTPUT / "runtime_behaviour_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n")

    print("\nSaved:", csv_path)
    print("Saved:", summary_path)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
