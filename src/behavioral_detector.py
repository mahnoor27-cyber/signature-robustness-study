#!/usr/bin/env python3
"""Behaviour-based detector for the signature-robustness study.

Instead of matching file content, this detector matches the ordered
sequence of file-system operations a sample performs. That sequence is
the one thing the benign reformatting transformations cannot change
without changing behaviour, so it is expected to stay invariant across
every variant while byte- and signature-level identity does not.

Workflow:
  1. build_signature(original) runs the baseline once and records its
     normalised operation sequence as the behavioural signature.
  2. detect(variant) runs the variant and returns whether its sequence
     matches the signature.

Tracing is done in a separate subprocess (behavior_trace_runner.py) with
a fresh run directory each time, so results are deterministic.
"""

import json
import os
import subprocess
import sys
import tempfile

_RUNNER = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "behavior_trace_runner.py")


def _trace(target_path):
    """Run `target_path` under the tracer and return its op sequence."""
    with tempfile.TemporaryDirectory(prefix="behtrace_") as run_dir:
        trace_out = os.path.join(run_dir, "trace.json")
        proc = subprocess.run(
            [sys.executable, "-I", _RUNNER,
             os.path.abspath(target_path), run_dir, trace_out],
            capture_output=True, text=True, timeout=60,
        )
        if not os.path.exists(trace_out):
            return None, proc.stderr
        with open(trace_out) as fh:
            data = json.load(fh)
        return [tuple(e) for e in data["sequence"]], proc.stderr


def build_signature(original_path):
    seq, err = _trace(original_path)
    if seq is None:
        raise RuntimeError("could not trace baseline: " + str(err))
    return {"sequence": seq}


def detect(variant_path, signature):
    seq, err = _trace(variant_path)
    matched = seq is not None and seq == signature["sequence"]
    return {
        "file": variant_path,
        "behavioural_sequence": seq,
        "matches_signature": bool(matched),
        "trace_error": err if seq is None else "",
    }


def sequence_str(seq):
    return " -> ".join(op + "(" + role + ")" for op, role in seq)


if __name__ == "__main__":
    # quick self-test: baseline should match itself
    base = sys.argv[1]
    sig = build_signature(base)
    print("signature:", sequence_str(sig["sequence"]))
    print(detect(base, sig)["matches_signature"])
