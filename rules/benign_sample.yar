/*
 * YARA rules for the signature-robustness study.
 *
 * These rules are written against the BENIGN research sample. They exist to
 * demonstrate how different kinds of content signature behave when a file is
 * reformatted in ordinary, benign ways. They are detectors for a known-good
 * study artefact, not indicators of anything malicious.
 *
 * Three tiers are compared:
 *   - exact_identity  : added at runtime by static_scan.py (SHA-256 equality).
 *                       Maximally brittle: matches only byte-identical files.
 *   - functional_tokens : keys on stable functional string constants.
 *                       Robust: survives formatting, comment and docstring edits.
 *   - docstring_phrase : keys on prose from the module docstring.
 *                       Brittle: misses variants whose docstrings are rewritten
 *                       or stripped, even though behaviour is unchanged.
 */

rule functional_tokens
{
    meta:
        description = "Keys on stable functional string constants of the sample"
        tier = "robust"
    strings:
        $marker = "ROBUSTNESS_STUDY_MARKER_V1"
        $logpfx = "robustness-study run"
    condition:
        all of them
}

rule docstring_phrase
{
    meta:
        description = "Keys on prose from the original module docstring"
        tier = "brittle"
    strings:
        $doc = "Benign research sample for the signature-robustness study"
    condition:
        $doc
}
