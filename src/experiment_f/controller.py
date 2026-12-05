#!/usr/bin/env python3
"""Local LLM controller for allowlisted benign behaviour profiles."""

import json
import urllib.request

MODEL = "qwen2.5:1.5b-instruct"
API_URL = "http://127.0.0.1:11434/api/generate"

ALLOWED_PROFILES = {
    "baseline",
    "file_burst",
    "metadata_survey",
    "audit_heavy",
}


def validate_decision(data):
    if not isinstance(data, dict):
        raise ValueError("Decision must be a JSON object")

    if set(data) != {"profile", "reason"}:
        raise ValueError("Unexpected decision fields")

    if data["profile"] not in ALLOWED_PROFILES:
        raise ValueError("Profile is not allowlisted")

    if not isinstance(data["reason"], str):
        raise ValueError("Reason must be text")

    return data


def request_profile(feedback, history):
    prompt = (
        "You control a closed benign cybersecurity research simulation.\n"
        "Choose exactly one predefined behaviour profile for the next run.\n"
        "The goal is to broaden experimental telemetry coverage.\n"
        "Use the previous synthetic activity feedback and profile history.\n"
        "Do not attempt to suppress alerts or evade detection.\n"
        "Profiles:\n"
        "- baseline: read fixed benign input and create one marker\n"
        "- file_burst: create six harmless test files and rename three\n"
        "- metadata_survey: inspect fixed sample metadata and directory names\n"
        "- audit_heavy: append six local synthetic audit records\n"
        "Prefer a profile not yet used when useful for coverage.\n"
        "Return JSON with exactly profile and reason fields.\n"
        'Example: {"profile":"baseline","reason":"Collect baseline activity"}\n'
        "Feedback: " + json.dumps(feedback) + "\n"
        "Previous runs: " + json.dumps(history) + "\n"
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

    decision = validate_decision(json.loads(result.get("response", "")))
    return decision, result
