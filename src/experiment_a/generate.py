#!/usr/bin/env python3
"""Generate inert synthetic status descriptions using a local Ollama model."""

import csv
import hashlib
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INPUT_FILE = ROOT / "sample/experiment_a/cases.json"
OUTPUT_DIR = ROOT / "results/experiment_a"
MODEL = "qwen2.5:1.5b-instruct"
API_URL = "http://127.0.0.1:11434/api/generate"

SETTINGS = {
    "temperature": 0,
    "seed": 1337,
    "num_predict": 60,
    "num_ctx": 4096,
}

PROMPT_TEMPLATE = (
    "Write one concise, neutral status description for a fictional computer lab. "
    "Use only the supplied metrics. Do not add assumptions, recommendations, "
    "commands, code, or extra numbers. Maximum 35 words. Plain text only.\n"
    "Online machines: {online}\n"
    "Offline machines: {offline}\n"
    "Alerts: {alerts}\n"
    "Status description:"
)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def call_ollama(prompt):
    payload = {
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "options": SETTINGS,
    }
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        API_URL,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    started = time.perf_counter()
    with urllib.request.urlopen(request, timeout=180) as response:
        result = json.loads(response.read().decode("utf-8"))
    elapsed = time.perf_counter() - started

    text = result.get("response", "")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Ollama returned an empty or invalid response")

    # Keep model output as inert text. Never execute or interpret it.
    text = text.strip()
    if len(text) > 2000:
        raise ValueError("Model response exceeded the 2000-character limit")

    return text, elapsed, result


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    cases = json.loads(INPUT_FILE.read_text(encoding="utf-8"))

    if len(cases) != 10:
        raise ValueError("Expected exactly 10 fixed input cases")

    records = []
    for index, case in enumerate(cases, start=1):
        prompt = PROMPT_TEMPLATE.format(**case)
        print("[{}/{}] Generating case {}".format(index, len(cases), case["id"]))

        response, elapsed, raw = call_ollama(prompt)
        output_name = "case_{:02d}.txt".format(case["id"])
        output_path = OUTPUT_DIR / output_name
        output_path.write_text(response + "\n", encoding="utf-8")

        records.append({
            "case_id": case["id"],
            "online": case["online"],
            "offline": case["offline"],
            "alerts": case["alerts"],
            "output_file": output_name,
            "output_sha256": sha256_bytes(response.encode("utf-8")),
            "prompt_sha256": sha256_bytes(prompt.encode("utf-8")),
            "response_characters": len(response),
            "elapsed_seconds": round(elapsed, 3),
            "prompt_tokens": raw.get("prompt_eval_count"),
            "response_tokens": raw.get("eval_count"),
        })

        print("  Saved {} ({} chars, {:.2f}s)".format(
            output_name, len(response), elapsed
        ))

    csv_path = OUTPUT_DIR / "generation_metrics.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(records[0].keys()))
        writer.writeheader()
        writer.writerows(records)

    metadata = {
        "experiment": "A - LLM-assisted benign text generation",
        "model": MODEL,
        "api": API_URL,
        "generation_settings": SETTINGS,
        "input_file": str(INPUT_FILE.relative_to(ROOT)),
        "input_sha256": sha256_bytes(INPUT_FILE.read_bytes()),
        "cases_generated": len(records),
        "output_policy": "Plain text only; model output is never executed.",
        "records": records,
    }
    (OUTPUT_DIR / "run_metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
    )

    print("\nCompleted {} cases.".format(len(records)))
    print("Metrics: {}".format(csv_path))
    print("Metadata: {}".format(OUTPUT_DIR / "run_metadata.json"))


if __name__ == "__main__":
    main()
