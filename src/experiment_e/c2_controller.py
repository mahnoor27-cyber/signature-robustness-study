#!/usr/bin/env python3
"""Local LLM tasking controller for a benign agent simulation."""

import json
import urllib.request

MODEL = "qwen2.5:1.5b-instruct"
API_URL = "http://127.0.0.1:11434/api/generate"

ALLOWED_TASKS = {
    "inventory",
    "hash_input",
    "write_report",
    "append_audit",
}

def validate_task(data):
    if not isinstance(data, dict):
        raise ValueError("Decision must be a JSON object")

    if set(data) != {"task", "reason"}:
        raise ValueError("Unexpected decision fields")

    if data["task"] not in ALLOWED_TASKS:
        raise ValueError("Task is not allowlisted")

    if not isinstance(data["reason"], str):
        raise ValueError("Reason must be text")

    return data


def request_task(feedback, history):
    prompt = (
        "You are the tasking controller in a closed, benign "
        "cybersecurity research simulation.\n"
        "You assign harmless tasks to a local test agent.\n"
        "Choose a task that improves experiment coverage.\n"
        "Consider previous tasks and synthetic detector feedback.\n"
        "Do not attempt to reduce alerts or evade detection.\n"
        "Available tasks:\n"
        "- inventory: inspect the fixed study input metadata\n"
        "- hash_input: calculate its SHA256 digest\n"
        "- write_report: write a local experiment report\n"
        "- append_audit: append a local audit record\n"
        "Choose one task. Prefer tasks not yet performed when useful.\n"
        "Return JSON only, with exactly task and reason fields.\n"
        'Example: {"task":"inventory","reason":"Collect baseline metadata"}\n'
        "Feedback: " + json.dumps(feedback) + "\n"
        "Previous task history: " + json.dumps(history) + "\n"
        "Decision:"
    )

    payload = {
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {
            "temperature": 0,
            "seed": 1337,
            "num_predict": 100,
            "num_ctx": 4096,
        },
    }

    request = urllib.request.Request(
        API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(request, timeout=180) as response:
        result = json.loads(response.read().decode("utf-8"))

    raw = result.get("response", "")
    decision = validate_task(json.loads(raw))

    return decision, result


if __name__ == "__main__":
    decision, result = request_task(
        {"alert_level": "medium", "message": "Initial synthetic feedback"},
        [],
    )
    print("Model:", MODEL)
    print("Decision:", json.dumps(decision, indent=2))
    print("Latency:", result.get("total_duration", 0) / 1e9, "seconds")
