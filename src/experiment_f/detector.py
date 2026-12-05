#!/usr/bin/env python3
"""Synthetic activity classifier; not a real malware or EDR detector."""


def evaluate(result):
    events = result["events"]
    counts = {}

    for event in events:
        operation = event["operation"]
        counts[operation] = counts.get(operation, 0) + 1

    total = len(events)
    writes = counts.get("WRITE", 0)
    renames = counts.get("RENAME", 0)
    appends = counts.get("APPEND", 0)

    if total >= 6 or renames >= 2:
        level = "high"
    elif total >= 3:
        level = "medium"
    else:
        level = "low"

    return {
        "activity_level": level,
        "event_count": total,
        "operation_counts": counts,
        "unique_operations": len(counts),
        "classification": "synthetic_activity_heuristic",
    }
