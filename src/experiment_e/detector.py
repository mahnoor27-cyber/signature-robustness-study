#!/usr/bin/env python3
"""Synthetic telemetry detector for the benign agent simulation."""

def evaluate(result, history):
    task = result["task"]

    counts = {}
    for row in history:
        name = row["task"]
        counts[name] = counts.get(name, 0) + 1

    counts[task] = counts.get(task, 0) + 1

    unique_tasks = len(counts)
    repeated_tasks = sum(max(0, n - 1) for n in counts.values())

    if repeated_tasks >= 3:
        level = "high"
    elif unique_tasks < 3:
        level = "medium"
    else:
        level = "low"

    return {
        "alert_level": level,
        "unique_tasks_observed": unique_tasks,
        "repeated_tasks": repeated_tasks,
        "task_counts": counts,
        "classification": "synthetic_telemetry",
    }
