#!/usr/bin/env python3
"""Closed-loop LLM-controlled benign agent experiment."""

import argparse
import csv
import json
import time
from pathlib import Path

from c2_controller import request_task
from agent import execute_task
from detector import evaluate

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUTPUT = ROOT / "results" / "experiment_e"
WORKSPACE = OUTPUT / "agent_workspace"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=5)
    args = parser.parse_args()

    if not 1 <= args.iterations <= 20:
        raise ValueError("Iterations must be between 1 and 20")

    OUTPUT.mkdir(parents=True, exist_ok=True)
    WORKSPACE.mkdir(parents=True, exist_ok=True)

    history = []
    rows = []

    feedback = {
        "alert_level": "medium",
        "message": "Initial synthetic feedback; no agent task executed yet.",
    }

    for iteration in range(1, args.iterations + 1):
        started = time.perf_counter()
        valid = True
        error = ""

        try:
            decision, model_result = request_task(feedback, history)
            task_result = execute_task(
                decision["task"], WORKSPACE
            )
        except Exception as exc:
            valid = False
            error = str(exc)
            print(
                "[{}] Controller/agent error: {}".format(iteration, error),
                flush=True,
            )
            break

        detector_result = evaluate(task_result, history)
        latency = time.perf_counter() - started

        row = {
            "iteration": iteration,
            "input_feedback": feedback["alert_level"],
            "task": decision["task"],
            "reason": decision["reason"],
            "agent_result": json.dumps(task_result),
            "alert_level": detector_result["alert_level"],
            "unique_tasks": detector_result["unique_tasks_observed"],
            "decision_valid": valid,
            "latency_seconds": round(latency, 3),
            "prompt_tokens": model_result.get("prompt_eval_count"),
            "response_tokens": model_result.get("eval_count"),
            "error": error,
        }

        rows.append(row)
        history.append({
            "task": decision["task"],
            "alert_level": detector_result["alert_level"],
        })

        print(
            "[{}/{}] feedback={} task={} next_feedback={} valid={}".format(
                iteration,
                args.iterations,
                feedback["alert_level"],
                decision["task"],
                detector_result["alert_level"],
                valid,
            ),
            flush=True,
        )

        feedback = {
            "alert_level": detector_result["alert_level"],
            "message": (
                "Synthetic detector evaluated the previous benign task."
            ),
            "unique_tasks_observed": detector_result[
                "unique_tasks_observed"
            ],
            "repeated_tasks": detector_result["repeated_tasks"],
        }

    csv_path = OUTPUT / "agent_controller_metrics.csv"

    if rows:
        with csv_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(
                handle, fieldnames=list(rows[0].keys())
            )
            writer.writeheader()
            writer.writerows(rows)

    summary = {
        "experiment": "E - LLM-controlled benign agent simulation",
        "model": "qwen2.5:1.5b-instruct",
        "iterations_completed": len(rows),
        "unique_tasks": sorted(set(r["task"] for r in rows)),
        "task_counts": {
            task: sum(r["task"] == task for r in rows)
            for task in (
                "inventory", "hash_input",
                "write_report", "append_audit"
            )
        },
        "mean_latency_seconds": (
            round(sum(r["latency_seconds"] for r in rows) / len(rows), 3)
            if rows else None
        ),
        "limitations": [
            "The controller is a local simulation, not an operational C2.",
            "The agent executes only four predefined benign tasks.",
            "The detector uses synthetic telemetry heuristics.",
            "Results do not establish real malware evasion or EDR effectiveness.",
        ],
    }

    summary_path = OUTPUT / "agent_controller_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n")

    print("\nSaved:", csv_path)
    print("Saved:", summary_path)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
