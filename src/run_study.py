#!/usr/bin/env python3
"""Orchestrator for the signature-robustness study.

Pipeline:
  1. Generate benign variants of the baseline sample.
  2. Build the behavioural signature from the original.
  3. For every file (original + variants) record:
       - representation metrics (SHA-256, TLSH distance, ssdeep, entropy)
       - static-signature results (YARA tiers, ClamAV if present)
       - behavioural detection (op-sequence match)
       - behavioural equivalence (same computed digest / output as original)
  4. Write results/metrics.csv, results/summary.{json,txt}
  5. Write figures/ (detection rate, TLSH spread, recognition vs corpus size)

All data produced here is real: it is measured from the files this run
generates, not fabricated.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import analysis
import static_scan
import behavioral_detector as bd
from variant_generator import generate_variants


def observable_output(script_path):
    """Run a script with a fixed input and return (digest, marker_body)."""
    with tempfile.TemporaryDirectory(prefix="obs_") as d:
        inp = os.path.join(d, "input.dat")
        with open(inp, "wb") as fh:
            fh.write(b"fixed study input payload for behavioural tracing\n")
        out_dir = os.path.join(d, "out")
        log = os.path.join(d, "run.log")
        proc = subprocess.run(
            [sys.executable, "-I", os.path.abspath(script_path), inp, out_dir, log],
            capture_output=True, text=True, timeout=60,
        )
        digest = None
        for line in proc.stdout.splitlines():
            if line.startswith("digest "):
                digest = line.split(" ", 1)[1].strip()
        marker_body = None
        if os.path.isdir(out_dir):
            files = sorted(os.listdir(out_dir))
            if files:
                with open(os.path.join(out_dir, files[0])) as fh:
                    marker_body = fh.read()
        return digest, marker_body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline", default=os.path.join(ROOT, "sample", "benign_sample.py"))
    ap.add_argument("--rules", default=os.path.join(ROOT, "rules", "benign_sample.yar"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results"))
    ap.add_argument("--figures", default=os.path.join(ROOT, "figures"))
    ap.add_argument("-n", "--count", type=int, default=40)
    ap.add_argument("-s", "--seed", type=int, default=1337)
    args = ap.parse_args()

    variants_dir = os.path.join(args.out, "variants")
    os.makedirs(variants_dir, exist_ok=True)
    os.makedirs(args.figures, exist_ok=True)

    with open(args.baseline) as fh:
        base_src = fh.read()

    # ---- generate variants ------------------------------------------------
    variants = generate_variants(base_src, args.count, args.seed)
    files = []
    orig_path = os.path.join(variants_dir, "variant_000_original.py")
    with open(orig_path, "w") as fh:
        fh.write(base_src)
    files.append(("variant_000_original", orig_path, "original"))
    for i, v in enumerate(variants, start=1):
        p = os.path.join(variants_dir, "variant_%03d.py" % i)
        with open(p, "w") as fh:
            fh.write(v["source"])
        files.append(("variant_%03d" % i, p, v["name"]))
    print("generated %d files (1 original + %d variants)" % (len(files), len(files) - 1))

    # ---- references -------------------------------------------------------
    ref = analysis.build_reference(orig_path)
    rules = static_scan.compile_rules(args.rules, ref["sha256"])
    sig = bd.build_signature(orig_path)
    base_digest, base_marker = observable_output(orig_path)
    print("behavioural signature:", bd.sequence_str(sig["sequence"]))

    # ---- per-file measurement --------------------------------------------
    rows = []
    for label, path, recipe in files:
        m = analysis.analyse_file(path, ref)
        s = static_scan.scan_file(rules, path)
        d = bd.detect(path, sig)
        vd, vmk = observable_output(path)
        rows.append({
            "label": label,
            "recipe": recipe,
            "size": m["size"],
            "sha256_short": m["sha256"][:12],
            "sha_matches_original": m["sha_matches_ref"],
            "entropy": m["entropy"],
            "tlsh_distance": m["tlsh_distance_to_ref"],
            "ssdeep_score": m["ssdeep_score_to_ref"],
            "yara_exact_identity": s["yara_exact_identity"],
            "yara_functional_tokens": s["yara_functional_tokens"],
            "yara_docstring_phrase": s["yara_docstring_phrase"],
            "clamav": s["clamav"],
            "behavioural_match": d["matches_signature"],
            "output_equivalent": (vd == base_digest and vmk is not None),
        })

    df = pd.DataFrame(rows)
    os.makedirs(args.out, exist_ok=True)
    df.to_csv(os.path.join(args.out, "metrics.csv"), index=False)

    # ---- summary (headline over the MUTATED set, excluding original) ------
    mut = df[df["recipe"] != "original"]
    n = len(mut)

    def rate(col):
        return round(100.0 * mut[col].sum() / n, 1) if n else 0.0

    unique_hashes = df["sha256_short"].nunique()
    summary = {
        "baseline": os.path.relpath(args.baseline, ROOT),
        "n_variants_excluding_original": n,
        "n_files_total": len(df),
        "unique_sha256_over_all_files": int(unique_hashes),
        "behavioural_signature": bd.sequence_str(sig["sequence"]),
        "ssdeep_available": analysis.HAVE_SSDEEP,
        "clamav_available": static_scan.clamav_available(),
        "recognition_rate_percent": {
            "exact_sha256_identity": rate("sha_matches_original"),
            "yara_exact_identity": rate("yara_exact_identity"),
            "yara_docstring_signature": rate("yara_docstring_phrase"),
            "yara_functional_signature": rate("yara_functional_tokens"),
            "behavioural_detector": rate("behavioural_match"),
        },
        "tlsh_distance_to_original": {
            "min": float(mut["tlsh_distance"].min()),
            "max": float(mut["tlsh_distance"].max()),
            "mean": round(float(mut["tlsh_distance"].mean()), 1),
        },
        "all_variants_output_equivalent": bool(mut["output_equivalent"].all()),
    }
    with open(os.path.join(args.out, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)

    lines = []
    lines.append("SIGNATURE-ROBUSTNESS STUDY - RESULTS SUMMARY")
    lines.append("=" * 52)
    lines.append("Files measured : %d (1 original + %d variants)" % (len(df), n))
    lines.append("Unique SHA-256 : %d of %d files are byte-distinct" % (unique_hashes, len(df)))
    lines.append("Behaviour sig  : " + summary["behavioural_signature"])
    lines.append("Output equiv.  : all variants reproduce the original's output = %s"
                 % summary["all_variants_output_equivalent"])
    lines.append("")
    lines.append("Recognition of the %d benign variants as 'the known sample':" % n)
    rr = summary["recognition_rate_percent"]
    lines.append("  Exact SHA-256 identity        : %5.1f %%" % rr["exact_sha256_identity"])
    lines.append("  YARA exact-identity rule      : %5.1f %%" % rr["yara_exact_identity"])
    lines.append("  YARA docstring signature      : %5.1f %%  (brittle)" % rr["yara_docstring_signature"])
    lines.append("  YARA functional signature     : %5.1f %%  (robust)" % rr["yara_functional_signature"])
    lines.append("  Behavioural detector          : %5.1f %%" % rr["behavioural_detector"])
    lines.append("")
    td = summary["tlsh_distance_to_original"]
    lines.append("TLSH distance to original (0=identical): min %.0f, mean %.1f, max %.0f"
                 % (td["min"], td["mean"], td["max"]))
    lines.append("ssdeep available: %s | ClamAV available: %s"
                 % (summary["ssdeep_available"], summary["clamav_available"]))
    summary_txt = "\n".join(lines)
    with open(os.path.join(args.out, "summary.txt"), "w") as fh:
        fh.write(summary_txt + "\n")
    print("\n" + summary_txt + "\n")

    make_figures(df, summary, args.figures)
    print("wrote metrics.csv, summary.json, summary.txt and figures/")


def make_figures(df, summary, fig_dir):
    plt.rcParams.update({"font.size": 10, "font.family": "DejaVu Sans"})
    mut = df[df["recipe"] != "original"]

    # Figure 1: recognition rate by method
    rr = summary["recognition_rate_percent"]
    labels = ["Exact\nSHA-256", "YARA\nexact", "YARA\ndocstring", "YARA\nfunctional", "Behavioural\ndetector"]
    vals = [rr["exact_sha256_identity"], rr["yara_exact_identity"],
            rr["yara_docstring_signature"], rr["yara_functional_signature"],
            rr["behavioural_detector"]]
    colors = ["#999999", "#999999", "#c0772c", "#2c6fbb", "#2f8f4e"]
    fig, ax = plt.subplots(figsize=(6.2, 3.6))
    bars = ax.bar(labels, vals, color=colors, edgecolor="black", linewidth=0.6)
    ax.set_ylabel("Variants recognised as the\nknown sample (%)")
    ax.set_ylim(0, 105)
    ax.set_title("Recognition of %d benign variants, by detection method"
                 % summary["n_variants_excluding_original"])
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + 2, "%.0f%%" % v,
                ha="center", va="bottom", fontsize=9)
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    fig.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig1_recognition_rate.png"), dpi=150)
    plt.close(fig)

    # Figure 2: TLSH distance to original, sorted
    d = sorted([x for x in mut["tlsh_distance"].tolist() if x is not None])
    fig, ax = plt.subplots(figsize=(6.2, 3.6))
    ax.bar(range(1, len(d) + 1), d, color="#2c6fbb", edgecolor="black", linewidth=0.3)
    ax.set_xlabel("Variant (sorted by distance)")
    ax.set_ylabel("TLSH distance to original\n(0 = identical)")
    ax.set_title("Structural distance of benign variants from the original")
    ax.grid(axis="y", linestyle=":", alpha=0.5)
    fig.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig2_tlsh_distance.png"), dpi=150)
    plt.close(fig)

    # Figure 3: cumulative recognition vs corpus size (exact vs behavioural)
    mut_sorted = mut.reset_index(drop=True)
    xs = list(range(1, len(mut_sorted) + 1))
    exact_cum = []
    beh_cum = []
    e = 0
    b = 0
    for i in range(len(mut_sorted)):
        e += 1 if mut_sorted.loc[i, "sha_matches_original"] else 0
        b += 1 if mut_sorted.loc[i, "behavioural_match"] else 0
        exact_cum.append(100.0 * e / (i + 1))
        beh_cum.append(100.0 * b / (i + 1))
    fig, ax = plt.subplots(figsize=(6.2, 3.6))
    ax.plot(xs, beh_cum, color="#2f8f4e", marker="o", markersize=3, label="Behavioural detector")
    ax.plot(xs, exact_cum, color="#999999", marker="s", markersize=3, label="Exact SHA-256 identity")
    ax.set_xlabel("Number of benign variants seen")
    ax.set_ylabel("Cumulative recognition rate (%)")
    ax.set_ylim(-5, 105)
    ax.set_title("Recognition as the corpus grows")
    ax.legend(loc="center right", fontsize=9)
    ax.grid(linestyle=":", alpha=0.5)
    fig.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig3_recognition_vs_size.png"), dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    main()
