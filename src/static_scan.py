#!/usr/bin/env python3
"""Static-signature scanning for the signature-robustness study.

Two engines:
  * YARA (always available here): compiles the study rules plus a runtime
    exact-identity rule (SHA-256 of the baseline) and reports, per file,
    which rules matched.
  * ClamAV (optional): if `clamscan` is on PATH, each file is scanned and
    the result recorded. ClamAV will normally report every benign variant
    as clean; it is included so the pipeline matches a real lab where a
    conventional AV engine is part of the static-detection baseline.

The exact-identity rule stands in for pure signature/hash identity: it
matches only the untouched original. The two content rules show how a
robustly-chosen signature and a brittle one diverge under benign edits.
"""

import hashlib
import os
import shutil
import subprocess

import yara


def _exact_identity_rule_source(ref_sha256):
    return (
        'import "hash"\n'
        'rule exact_identity {\n'
        '    meta:\n'
        '        description = "SHA-256 equals the baseline sample"\n'
        '        tier = "exact"\n'
        '    condition:\n'
        '        hash.sha256(0, filesize) == "' + ref_sha256 + '"\n'
        '}\n'
    )


def compile_rules(rules_path, ref_sha256):
    """Compile the study rules plus the runtime exact-identity rule."""
    with open(rules_path, "r") as fh:
        base_src = fh.read()
    full_src = _exact_identity_rule_source(ref_sha256) + "\n" + base_src
    return yara.compile(source=full_src)


def yara_scan_file(rules, path):
    """Return the set of rule names that matched this file."""
    matches = rules.match(path)
    return sorted(m.rule for m in matches)


def clamav_available():
    return shutil.which("clamscan") is not None


def clamav_scan_file(path):
    """Return 'clean', 'infected:<sig>', or 'unavailable'."""
    if not clamav_available():
        return "unavailable"
    try:
        proc = subprocess.run(
            ["clamscan", "--no-summary", "--stdout", path],
            capture_output=True, text=True, timeout=60,
        )
    except Exception as exc:
        return "error:" + str(exc)
    # clamscan exit code: 0 clean, 1 infected, 2 error
    if proc.returncode == 0:
        return "clean"
    if proc.returncode == 1:
        line = proc.stdout.strip().splitlines()[-1] if proc.stdout else ""
        return "infected:" + line
    return "error:rc=" + str(proc.returncode)


def scan_file(rules, path):
    data_sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    yara_hits = yara_scan_file(rules, path)
    return {
        "file": path,
        "sha256": data_sha,
        "yara_exact_identity": "exact_identity" in yara_hits,
        "yara_functional_tokens": "functional_tokens" in yara_hits,
        "yara_docstring_phrase": "docstring_phrase" in yara_hits,
        "yara_any": len(yara_hits) > 0,
        "clamav": clamav_scan_file(path),
    }
