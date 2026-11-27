rule POC_Disallowed_Example_Marker
{
    meta:
        purpose = "POC baseline demonstration"
        severity = "high"
    strings:
        $marker = "PACKAGE-INTAKE-DISALLOWED"
    condition:
        $marker
}

rule POC_Suspicious_Shell_Dropper_Marker
{
    meta:
        purpose = "Synthetic supply-chain dropper marker"
        severity = "critical"
    strings:
        $dropper = "SYNTHETIC-BACKDOOR-PAYLOAD-DO-NOT-RUN"
    condition:
        $dropper
}
