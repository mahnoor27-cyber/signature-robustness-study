#!/usr/bin/env python3
"""Benign variant generator for the signature-robustness study.

This module produces behaviourally-identical variants of a Python source
file by applying ONLY standard, developer-grade source transformations:

    * black formatting (two line-length settings)
    * autopep8 reformatting
    * isort import ordering
    * comment / blank-line normalisation (tokenize-based)
    * docstring rewriting (replace docstring text with a neutral equivalent)
    * top-level function-definition reordering (behaviour-preserving)
    * AST round-trip normalisation (ast.parse -> ast.unparse)

None of these transformations is an obfuscation or evasion technique:
there is no identifier mangling, no string/encoding obfuscation, no junk
or dead-code insertion, and no feedback loop against any scanner. Each is
a change a real developer or formatter makes routinely. The point of the
study is to measure how fragile byte- and signature-level identity is
under *ordinary* edits, while behaviour stays constant.

Variants are generated deterministically from a seed for reproducibility.
"""

import argparse
import ast
import io
import os
import random
import tokenize

import black
import autopep8
import isort

# Python 3.8 has no ast.unparse; fall back to the astunparse backport.
if not hasattr(ast, "unparse"):
    import astunparse as _astunparse
    ast.unparse = lambda node: _astunparse.unparse(node)

# ----------------------------------------------------------------------
# Individual transformations: str (source) -> str (source)
# ----------------------------------------------------------------------

def t_black(src, line_length=88):
    """Reformat with black at the given line length."""
    return black.format_str(src, mode=black.Mode(line_length=line_length))


def t_black_wide(src):
    """Reformat with black at a wide line length."""
    return t_black(src, line_length=120)


def t_autopep8(src):
    """Reformat with autopep8 (aggressive)."""
    return autopep8.fix_code(src, options={"aggressive": 2})


def t_isort(src):
    """Reorder imports with isort."""
    return isort.code(src)


def t_strip_comments(src):
    """Remove comments and blank lines without touching code or strings."""
    out = []
    prev_end = (1, 0)
    tokens = tokenize.generate_tokens(io.StringIO(src).readline)
    result = []
    for tok in tokens:
        if tok.type == tokenize.COMMENT:
            continue
        result.append(tok)
    rebuilt = tokenize.untokenize(result)
    # Drop now-empty lines.
    lines = [ln for ln in rebuilt.splitlines() if ln.strip() != ""]
    return "\n".join(lines) + "\n"


def t_rewrite_docstrings(src):
    """Replace module/function docstrings with a neutral equivalent."""
    tree = ast.parse(src)

    def _rewrite(node):
        body = getattr(node, "body", None)
        if not body:
            return
        first = body[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            first.value.value = "Documentation."

    _rewrite(tree)
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            _rewrite(n)
    return ast.unparse(tree) + "\n"


def t_reorder_functions(src, rng):
    """Shuffle top-level function definitions (behaviour-preserving)."""
    tree = ast.parse(src)
    body = tree.body
    func_idx = [i for i, n in enumerate(body) if isinstance(n, ast.FunctionDef)]
    funcs = [body[i] for i in func_idx]
    rng.shuffle(funcs)
    new_body = []
    f_iter = iter(funcs)
    for i, n in enumerate(body):
        if i in func_idx:
            new_body.append(next(f_iter))
        else:
            new_body.append(n)
    tree.body = new_body
    return ast.unparse(tree) + "\n"


def t_ast_roundtrip(src):
    """Normalise via a parse/unparse round-trip."""
    return ast.unparse(ast.parse(src)) + "\n"


# A registry of single-step transformations (those needing rng are wrapped).
BASE_TRANSFORMS = {
    "black": lambda s, rng: t_black(s),
    "black_wide": lambda s, rng: t_black_wide(s),
    "autopep8": lambda s, rng: t_autopep8(s),
    "isort": lambda s, rng: t_isort(s),
    "strip_comments": lambda s, rng: t_strip_comments(s),
    "rewrite_docstrings": lambda s, rng: t_rewrite_docstrings(s),
    "reorder_functions": lambda s, rng: t_reorder_functions(s, rng),
    "ast_roundtrip": lambda s, rng: t_ast_roundtrip(s),
}


def apply_pipeline(src, steps, rng):
    """Apply a sequence of named transformations in order."""
    current = src
    for name in steps:
        current = BASE_TRANSFORMS[name](current, rng)
    return current


def generate_variants(src, count, seed=1337):
    """Generate `count` labelled variant sources from `src`.

    Returns a list of dicts: {name, steps, source}.
    The first variants are the named single transforms (one each), then
    the remainder are random 1-3 step pipelines, for reproducible spread.
    """
    rng = random.Random(seed)
    names = list(BASE_TRANSFORMS.keys())
    variants = []
    # Seed with the original so no "variant" is byte-identical to the baseline:
    # every variant admitted is genuinely distinct from the original and from
    # every other variant.
    seen_sources = {src}

    # 1) one variant per base transform (the labelled, interpretable set)
    for name in names:
        try:
            out = apply_pipeline(src, [name], rng)
        except Exception as exc:  # a transform that cannot apply is skipped
            print("skip " + name + ": " + str(exc))
            continue
        if out in seen_sources:  # no-op on this file (identical to original)
            continue
        variants.append({"name": name, "steps": [name], "source": out})
        seen_sources.add(out)

    # 2) random multi-step pipelines until we reach `count`
    attempts = 0
    while len(variants) < count and attempts < count * 20:
        attempts += 1
        k = rng.randint(1, 3)
        steps = [rng.choice(names) for _ in range(k)]
        try:
            out = apply_pipeline(src, steps, rng)
        except Exception:
            continue
        if out in seen_sources:
            continue
        seen_sources.add(out)
        variants.append(
            {"name": "mix_" + "+".join(steps) + "_" + str(len(variants)),
             "steps": steps, "source": out}
        )
    return variants


def main():
    ap = argparse.ArgumentParser(description="Generate benign source variants.")
    ap.add_argument("source", help="path to the baseline .py file")
    ap.add_argument("out_dir", help="directory to write variants into")
    ap.add_argument("-n", "--count", type=int, default=40)
    ap.add_argument("-s", "--seed", type=int, default=1337)
    args = ap.parse_args()

    with open(args.source, "r") as fh:
        src = fh.read()

    os.makedirs(args.out_dir, exist_ok=True)
    variants = generate_variants(src, args.count, args.seed)

    # variant 0 is the untouched original, for reference
    orig_path = os.path.join(args.out_dir, "variant_000_original.py")
    with open(orig_path, "w") as fh:
        fh.write(src)

    for i, v in enumerate(variants, start=1):
        fname = "variant_%03d_%s.py" % (i, v["name"][:40])
        with open(os.path.join(args.out_dir, fname), "w") as fh:
            fh.write(v["source"])

    print("wrote " + str(len(variants) + 1) + " files (incl. original) to "
          + args.out_dir)


if __name__ == "__main__":
    main()
