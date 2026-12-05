rule ExperimentA_Exact_Phrase
{
    meta:
        description = "Exact phrase signature for the repeated LLM output"
        experiment = "A - benign text artifact analysis"

    strings:
        $phrase = "Operational efficiency: 90%." ascii

    condition:
        $phrase
}

rule ExperimentA_Telemetry_Keywords
{
    meta:
        description = "Broad telemetry keyword signature"
        experiment = "A - benign text artifact analysis"

    strings:
        $a = "online" nocase ascii
        $b = "offline" nocase ascii
        $c = "alert" nocase ascii
        $d = "machine" nocase ascii
        $e = "lab" nocase ascii
        $f = "idle" nocase ascii
        $g = "favorable" nocase ascii
        $h = "operational" nocase ascii

    condition:
        2 of them
}
