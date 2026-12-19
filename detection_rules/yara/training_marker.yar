rule OpenSOC_Training_Marker
{
    meta:
        description = "Matches a harmless training marker, not malware"
        author = "OpenSOC Toolkit"
    strings:
        $marker = "OPENSOC_TRAINING_MARKER" ascii
    condition:
        $marker
}
