#!/usr/bin/env python3
"""Executes only predefined harmless tasks in a local workspace."""

import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "sample" / "benign_sample.py"


def execute_task(task, workspace):
    workspace = Path(workspace).resolve()
    workspace.mkdir(parents=True, exist_ok=True)

    if task == "inventory":
        stat = SAMPLE.stat()
        result = {
            "task": task,
            "file_name": SAMPLE.name,
            "file_size": stat.st_size,
            "file_type": "Python source",
        }

    elif task == "hash_input":
        digest = hashlib.sha256(SAMPLE.read_bytes()).hexdigest()
        result = {
            "task": task,
            "sha256": digest,
        }

    elif task == "write_report":
        report = workspace / "agent_report.json"
        content = {
            "created": datetime.now(timezone.utc).isoformat(),
            "source": SAMPLE.name,
            "purpose": "Benign research simulation",
        }
        report.write_text(json.dumps(content, indent=2))
        result = {
            "task": task,
            "output": report.name,
            "bytes_written": report.stat().st_size,
        }

    elif task == "append_audit":
        audit = workspace / "agent_audit.log"
        entry = datetime.now(timezone.utc).isoformat() + " task_completed\n"
        with audit.open("a") as handle:
            handle.write(entry)
        result = {
            "task": task,
            "output": audit.name,
            "bytes_written": len(entry.encode("utf-8")),
        }

    else:
        raise ValueError("Task not permitted: " + str(task))

    return result
