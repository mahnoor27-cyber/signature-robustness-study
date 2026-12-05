# Methodology

## Research question

When a program is changed in ordinary, benign ways that do not alter what it
does, how much does its **identity at the byte and signature level** change,
and do detection methods that key on **behaviour** remain stable where methods
that key on **content** do not?

## Why this is a detection-robustness study (and strictly benign)

The study measures a property of *detectors*, not of malware. It uses one
harmless baseline program and transforms only its **representation** using
standard developer tools (formatters, import sorting, comment/docstring
normalisation, function reordering, AST round-trip). There is no obfuscation
engine, no identifier or string mangling, no junk-code insertion, no
encoding/encryption, and no feedback loop against any scanner. Nothing here is
built to evade detection; the transformations are the kind of edits a linter or
code reviewer applies every day.

## Design

1. **Baseline sample.** A fixed benign Python script whose only actions are
   `read input -> compute SHA-256 -> write marker -> append log`. This ordered
   sequence of file operations is its *behavioural contract*.

2. **Variant corpus.** The baseline is transformed into N behaviourally
   identical variants using only benign transformations. Variants are
   generated deterministically from a seed, and each is verified to reproduce
   the baseline's exact output before being used.

3. **Measurement, per file.**
   - *Exact identity:* SHA-256 / MD5 (a single bit change breaks it).
   - *Fuzzy similarity:* TLSH distance to the original (0 = identical); ssdeep
     score (0–100) when available.
   - *Entropy:* Shannon entropy of the bytes.
   - *Static signature (YARA):* three tiers —
     `exact_identity` (SHA-256 equality, maximally brittle),
     `docstring_phrase` (keys on docstring prose — brittle to benign doc edits),
     `functional_tokens` (keys on stable functional constants — robust here).
   - *Static signature (ClamAV):* optional conventional AV scan.
   - *Behaviour:* the ordered file-operation sequence, captured with a Python
     audit hook in an isolated run directory, compared against the baseline's
     sequence.

4. **Analysis.** Recognition rate per method over the variant set; the spread
   of TLSH distances; and recognition as the corpus grows.

## What the result shows

Byte-exact identity recognises **none** of the benign variants; a signature
keyed on superficial/prose features is **brittle** (it misses variants whose
docstrings were edited); a signature keyed on invariant functional tokens is
**robust** against these edits; and the **behavioural** detector recognises
**all** variants, because the one thing the benign edits cannot change is what
the program does.

The honest nuance — and the paper's point — is that robustness is a property of
*what a detector keys on*. A well-chosen content signature survived these
particular benign edits, but it is still a content signature and can be defeated
by changing the tokens it keys on. A behavioural invariant cannot be changed
without changing the program's behaviour, which is why behaviour-based detection
is robust *in principle*, not just against the transformations tested here.

## Threats to validity

- **Single sample / single language.** Results are demonstrated on one small
  Python program. Generalisation to compiled binaries and larger programs is
  future work.
- **Benign transformations only.** The study deliberately does not test
  adversarial obfuscation; it measures robustness to *ordinary* change. The
  claim about behavioural robustness *in principle* is argued, not measured
  against an adversary.
- **Audit-hook tracing** captures file operations at the Python level; a
  production deployment would use OS-level tracing (e.g. `strace`, eBPF, ETW).
  The repository documents `strace` as the production path.
