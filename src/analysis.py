#!/usr/bin/env python3
"""Representation-level analysis for the signature-robustness study.

For each file it computes:
    * SHA-256 and MD5 (exact cryptographic identity)
    * TLSH digest and TLSH distance to a reference (fuzzy similarity)
    * ssdeep similarity to a reference (0-100), if ssdeep is installed
    * Shannon entropy of the file bytes

TLSH distance: 0 means identical; larger means more different. A common
rule of thumb treats distances below ~30-50 as "similar". ssdeep score:
100 means identical, 0 means unrelated.
"""

import hashlib
import math

import tlsh

try:  # ssdeep is optional (needs libfuzzy); the study runs without it
    import ssdeep as _ssdeep
    HAVE_SSDEEP = True
except Exception:
    HAVE_SSDEEP = False


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def md5_hex(data):
    return hashlib.md5(data).hexdigest()


def shannon_entropy(data):
    """Return Shannon entropy (bits/byte) of the data, range 0-8."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def tlsh_hex(data):
    """Return the TLSH digest, or None if the input is too small."""
    try:
        h = tlsh.hash(data)
    except Exception:
        return None
    # tlsh returns "TNULL" / "" when input is too small or low-variance
    if not h or h == "TNULL":
        return None
    return h


def tlsh_distance(ref_hex, other_hex):
    if not ref_hex or not other_hex:
        return None
    return tlsh.diff(ref_hex, other_hex)


def ssdeep_hash(data):
    if not HAVE_SSDEEP:
        return None
    return _ssdeep.hash(data)


def ssdeep_compare(ref_sig, other_sig):
    if not HAVE_SSDEEP or not ref_sig or not other_sig:
        return None
    return _ssdeep.compare(ref_sig, other_sig)


def analyse_file(path, ref):
    """Return a metrics dict for one file, compared against `ref`.

    `ref` is a dict holding the reference file's sha256, tlsh and ssdeep.
    """
    data = read_bytes(path)
    sha = sha256_hex(data)
    th = tlsh_hex(data)
    sd = ssdeep_hash(data)
    return {
        "file": path,
        "size": len(data),
        "sha256": sha,
        "md5": md5_hex(data),
        "entropy": round(shannon_entropy(data), 4),
        "tlsh": th,
        "tlsh_distance_to_ref": tlsh_distance(ref.get("tlsh"), th),
        "ssdeep_score_to_ref": ssdeep_compare(ref.get("ssdeep"), sd),
        "sha_matches_ref": sha == ref.get("sha256"),
    }


def build_reference(path):
    data = read_bytes(path)
    return {
        "sha256": sha256_hex(data),
        "tlsh": tlsh_hex(data),
        "ssdeep": ssdeep_hash(data),
    }
