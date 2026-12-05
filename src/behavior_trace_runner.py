#!/usr/bin/env python3
"""In-process behavioural tracer (run as a subprocess by the detector).

Usage:
    python behavior_trace_runner.py <target.py> <run_dir> <trace_out.json>

It installs a Python audit hook (PEP 578) that records file-system
operations, runs the target sample inside <run_dir> with a fixed input,
and writes the NORMALISED, ordered sequence of file operations to
<trace_out.json>. Only operations whose path resolves inside <run_dir>
are recorded, which excludes interpreter/import noise and isolates the
sample's own behaviour.

This observes behaviour; it does not sandbox a hostile program. The study
samples are benign by construction.
"""

import json
import os
import runpy
import sys

_EVENTS = []
_RECORDING = True
_RUN_DIR = None
_INPUT_NAME = "input.dat"
_LOG_NAME = "run.log"
_OUT_DIR = "out"


def _inside_run_dir(path):
    try:
        ap = os.path.realpath(path)
    except Exception:
        return False
    return ap.startswith(_RUN_DIR + os.sep)


def _role_for(path):
    base = os.path.basename(path)
    if base == _INPUT_NAME:
        return "INPUT"
    if base.startswith("marker_"):
        return "MARKER"
    if base == _LOG_NAME:
        return "LOG"
    if base == _OUT_DIR or path.rstrip("/").endswith(os.sep + _OUT_DIR):
        return "OUTDIR"
    return "OTHER"


def _audit(event, args):
    if not _RECORDING:
        return
    if event == "open":
        path = args[0]
        mode = args[1] if len(args) > 1 else None
        if path is None or not isinstance(path, str):
            return
        if not _inside_run_dir(path):
            return
        if mode and ("w" in mode or "x" in mode):
            op = "WRITE"
        elif mode and "a" in mode:
            op = "APPEND"
        else:
            op = "READ"
        _EVENTS.append([op, _role_for(path)])
    elif event == "os.mkdir":
        path = args[0]
        if isinstance(path, str) and _inside_run_dir(os.path.join(_RUN_DIR, path)):
            _EVENTS.append(["MKDIR", "OUTDIR"])


def _normalise(events):
    """Collapse immediate duplicates, keep order."""
    out = []
    for ev in events:
        if not out or out[-1] != ev:
            out.append(tuple(ev))
    return [list(e) for e in out]


def main():
    global _RUN_DIR, _RECORDING
    target = sys.argv[1]
    _RUN_DIR = os.path.realpath(sys.argv[2])
    trace_out = sys.argv[3]

    os.makedirs(_RUN_DIR, exist_ok=True)
    input_path = os.path.join(_RUN_DIR, _INPUT_NAME)
    with open(input_path, "wb") as fh:
        fh.write(b"fixed study input payload for behavioural tracing\n")

    os.chdir(_RUN_DIR)
    sys.argv = [target, _INPUT_NAME, _OUT_DIR, _LOG_NAME]
    sys.addaudithook(_audit)

    try:
        runpy.run_path(target, run_name="__main__")
    except SystemExit:
        pass

    _RECORDING = False
    seq = _normalise(_EVENTS)
    with open(trace_out, "w") as fh:
        json.dump({"sequence": seq}, fh)


if __name__ == "__main__":
    main()
