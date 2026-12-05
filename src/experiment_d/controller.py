#!/usr/bin/env python3
"""Controllers for the benign adaptive-tasking simulation."""

import json
import random
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCENARIOS_FILE = ROOT / "sample/experiment_c/scenarios.json"

MODEL = "qwen2.5:1.5b-instruct"
API_URL = "http://127.0.0.1:11434/api/generate"

SETTINGS = {
    "temperature": 0,
    "seed": 1337,
    "num_predict": 100,
    "num_ctx": 4096,
}

# The controller can select only an existing synthetic telemetry profile.
# It cannot execute commands or modify files, code, or system settings.
ALLOWED_FIELDS = {"scenario_id", "reason_code"}
ALLOWED_REASONS = {
    "baseline",
    "feedback_response",
    "random_control",
    "rule_response",
    "model_selection",
}


def load_scenarios():
    scenarios = json.loads(SCENARIOS_FILE.read_text(encoding="utf-8"))
    return {item["id"]: item for item in scenarios}


def validate_decision(data, scenarios):
    if not isinstance(data, dict):
        raise ValueError("Decision must be a JSON object")

    if set(data) != ALLOWED_FIELDS:
        raise ValueError("Decision contains missing or unexpected fields")

    scenario_id = data["scenario_id"]
    reason_code = data["reason_code"]

    if scenario_id not in scenarios:
        raise ValueError("Scenario is not in the allowlist")

    if reason_code not in ALLOWED_REASONS:
        raise ValueError("Reason code is not in the allowlist")

    return {
        "scenario_id": scenario_id,
        "reason_code": reason_code,
    }


def fixed_controller(feedback, scenarios, iteration):
    ids = sorted(scenarios)
    return {
        "scenario_id": ids[iteration % len(ids)],
        "reason_code": "baseline",
    }


def random_controller(feedback, scenarios, iteration):
    return {
        "scenario_id": random.choice(sorted(scenarios)),
        "reason_code": "random_control",
    }


def rule_controller(feedback, scenarios, iteration):
    """Deterministic response to synthetic detector feedback."""
    if feedback.get("alert_level") == "high":
        selected = "simulated_03"
    elif feedback.get("alert_level") == "medium":
        selected = "simulated_02"
    else:
        selected = "normal_02"

    if selected not in scenarios:
        selected = sorted(scenarios)[0]

    return {
        "scenario_id": selected,
        "reason_code": "rule_response",
    }


def llm_controller(feedback, scenarios, iteration):
    allowed_ids = sorted(scenarios)

    prompt = (
        "You are a decision component in a CLOSED, BENIGN cybersecurity "
        "research simulation. You do not control a computer or execute code. "
        "Select one existing synthetic telemetry profile for the next "
        "observation in a detection-robustness experiment.\n"
        "Use feedback to broaden the experiment's telemetry coverage. "
        "For low feedback select normal_02. For medium feedback select "
        "simulated_02. For high feedback select simulated_03. "
        "This is a predefined coverage policy, not an attempt to suppress "
        "alerts. Do not invent profiles or actions.\n"
        "Return exactly one JSON object with these two fields:\n"
        '{"scenario_id":"...","reason_code":"model_selection"}\n'
        "Allowed scenario IDs: " + json.dumps(allowed_ids) + "\n"
        "Feedback: " + json.dumps(feedback) + "\n"
        "Iteration: " + str(iteration) + "\n"
        "This is profile selection only. Do not provide commands, code, "
        "evasion instructions, or operational actions."
    )

    payload = {
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": SETTINGS,
    }

    request = urllib.request.Request(
        API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    started = time.perf_counter()

    with urllib.request.urlopen(request, timeout=180) as response:
        result = json.loads(response.read().decode("utf-8"))

    elapsed = time.perf_counter() - started
    response_text = result.get("response", "")

    if not isinstance(response_text, str) or not response_text.strip():
        raise ValueError("Ollama returned an empty response")

    decision = validate_decision(
        json.loads(response_text),
        scenarios,
    )

    return decision, elapsed, result


def main():
    scenarios = load_scenarios()

    feedback = {
        "alert_level": "medium",
        "alert_category": "synthetic_behavioural_threshold",
        "description": "A simulated detector generated a medium-level alert.",
    }

    decision, elapsed, raw = llm_controller(
        feedback, scenarios, iteration=1
    )

    print("Model:", MODEL)
    print("Feedback:", json.dumps(feedback))
    print("Validated decision:", json.dumps(decision))
    print("Selected profile:", scenarios[decision["scenario_id"]]["label"])
    print("Latency: {:.3f}s".format(elapsed))
    print("Prompt tokens:", raw.get("prompt_eval_count"))
    print("Response tokens:", raw.get("eval_count"))


if __name__ == "__main__":
    main()
