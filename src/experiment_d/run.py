#!/usr/bin/env python3
"""Controlled comparison of fixed, random, rule and LLM profile selection."""

import argparse
import csv
import json
import random
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import controller

OUTPUT = ROOT / "results/experiment_d"


def classify(s):
    writes = s["write_events"]
    renames = s["rename_events"]
    entropy = s["entropy_change"]

    if writes >= 70 and renames >= 60 and entropy >= 0.55:
        return "high"
    if writes >= 10 or renames >= 1:
        return "medium"
    return "low"


def run_condition(name, scenarios, iterations, seed):
    rows = []
    feedback = {
        "alert_level": "medium",
        "alert_category": "synthetic_initial_condition",
        "description": "Shared medium-alert starting condition for all controllers.",
    }

    rng = random.Random(seed)

    for i in range(iterations):
        started = time.perf_counter()
        valid = True
        error = ""
        prompt_tokens = None
        response_tokens = None

        try:
            if name == "fixed":
                decision = controller.fixed_controller(feedback, scenarios, i)
            elif name == "random":
                decision = {
                    "scenario_id": rng.choice(sorted(scenarios)),
                    "reason_code": "random_control",
                }
            elif name == "rule":
                decision = controller.rule_controller(feedback, scenarios, i)
            else:
                decision, _, raw = controller.llm_controller(
                    feedback, scenarios, i
                )
                prompt_tokens = raw.get("prompt_eval_count")
                response_tokens = raw.get("eval_count")

            decision = controller.validate_decision(decision, scenarios)

        except Exception as exc:
            valid = False
            error = str(exc)
            decision = {
                "scenario_id": sorted(scenarios)[0],
                "reason_code": "baseline",
            }

        latency = time.perf_counter() - started
        scenario = scenarios[decision["scenario_id"]]
        alert = classify(scenario)

        row = {
            "controller": name,
            "iteration": i + 1,
            "input_feedback": feedback["alert_level"],
            "scenario_id": scenario["id"],
            "scenario_label": scenario["label"],
            "reason_code": decision["reason_code"],
            "synthetic_alert": alert,
            "decision_valid": valid,
            "latency_seconds": round(latency, 3),
            "prompt_tokens": prompt_tokens,
            "response_tokens": response_tokens,
            "error": error,
        }
        rows.append(row)

        print(
            "[{}] {}/{} feedback={} profile={} alert={} valid={}".format(
                name, i + 1, iterations, feedback["alert_level"],
                scenario["id"], alert, valid
            ),
            flush=True,
        )

        feedback = {
            "alert_level": alert,
            "alert_category": "synthetic_telemetry_threshold",
            "description": (
                "Previous synthetic profile produced a {} alert.".format(alert)
            ),
        }

    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument("--seed", type=int, default=1337)
    args = parser.parse_args()

    if not 1 <= args.iterations <= 20:
        raise ValueError("Iterations must be between 1 and 20.")

    scenarios = controller.load_scenarios()
    OUTPUT.mkdir(parents=True, exist_ok=True)

    all_rows = []
    for name in ("fixed", "random", "rule", "llm"):
        all_rows.extend(
            run_condition(name, scenarios, args.iterations, args.seed)
        )

    csv_path = OUTPUT / "controller_metrics.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(all_rows[0]))
        writer.writeheader()
        writer.writerows(all_rows)

    summary = {
        "experiment": "D - LLM-controlled adaptive benign simulation",
        "model": controller.MODEL,
        "iterations_per_controller": args.iterations,
        "random_seed": args.seed,
        "synthetic_detector": {
            "high": "writes >= 70 AND renames >= 60 AND entropy >= 0.55",
            "medium": "writes >= 10 OR renames >= 1",
            "low": "otherwise",
        },
        "conditions": {},
        "limitations": [
            "All profiles are synthetic telemetry, not executable malware.",
            "The LLM selects only predefined profile IDs.",
            "The threshold detector is a study heuristic, not a validated EDR.",
            "Controller-specific alert distributions are not detector accuracy.",
            "Failed LLM decisions use the first profile as a fallback and are marked invalid.",
        ],
    }

    for name in ("fixed", "random", "rule", "llm"):
        subset = [r for r in all_rows if r["controller"] == name]
        summary["conditions"][name] = {
            "valid_decisions": sum(r["decision_valid"] for r in subset),
            "invalid_decisions": sum(not r["decision_valid"] for r in subset),
            "mean_latency_seconds": round(
                sum(r["latency_seconds"] for r in subset) / len(subset), 3
            ),
            "profile_selections": {
                sid: sum(r["scenario_id"] == sid for r in subset)
                for sid in sorted(scenarios)
            },
            "alert_distribution": {
                level: sum(r["synthetic_alert"] == level for r in subset)
                for level in ("low", "medium", "high")
            },
        }

    json_path = OUTPUT / "controller_summary.json"
    json_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("\nSaved:", csv_path)
    print("Saved:", json_path)
    print(json.dumps(summary["conditions"], indent=2))


if __name__ == "__main__":
    main()
