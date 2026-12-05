#!/usr/bin/env python3
"""Benign research sample for the signature-robustness study.

This program is deliberately harmless. Its ONLY actions are:
  1. Read a designated local input file.
  2. Compute a SHA-256 digest of the bytes it read.
  3. Write a timestamped marker file (containing that digest) into a
     dedicated local output directory.
  4. Append one line to a local run log.

It performs NO networking, NO remote command execution, NO persistence,
and nothing destructive. It exists solely to provide a realistic but
benign base of code structure (file read -> compute -> file write -> log)
on which representation-level mutation and detection can be measured.

Behavioural contract (the invariant the behavioural detector keys on):
    OPEN_READ(input) -> WRITE(marker) -> WRITE(log)
Every reformatted variant of this file must preserve exactly this
ordered sequence of file operations.
"""

import hashlib
import os
import sys
from datetime import datetime

MARKER_TAG = "ROBUSTNESS_STUDY_MARKER_V1"
LOG_LINE_PREFIX = "robustness-study run"


def read_input(input_path):
    """Read and return the raw bytes of the input file."""
    with open(input_path, "rb") as handle:
        data = handle.read()
    return data


def compute_digest(data):
    """Return the hex SHA-256 digest of the given bytes."""
    hasher = hashlib.sha256()
    hasher.update(data)
    return hasher.hexdigest()


def write_marker(output_dir, digest):
    """Write a timestamped marker file and return its path."""
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    marker_path = os.path.join(output_dir, "marker_" + stamp + ".txt")
    with open(marker_path, "w") as handle:
        handle.write(MARKER_TAG + "\n")
        handle.write("digest=" + digest + "\n")
    return marker_path


def append_log(log_path, digest):
    """Append a single run record to the local log file."""
    stamp = datetime.now().isoformat()
    with open(log_path, "a") as handle:
        handle.write(LOG_LINE_PREFIX + " " + stamp + " " + digest + "\n")


def main():
    input_path = sys.argv[1] if len(sys.argv) > 1 else "input.dat"
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "out"
    log_path = sys.argv[3] if len(sys.argv) > 3 else "run.log"

    os.makedirs(output_dir, exist_ok=True)

    data = read_input(input_path)
    digest = compute_digest(data)
    marker_path = write_marker(output_dir, digest)
    append_log(log_path, digest)

    print("read " + str(len(data)) + " bytes from " + input_path)
    print("digest " + digest)
    print("marker " + marker_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
