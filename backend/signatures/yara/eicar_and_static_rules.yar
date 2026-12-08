/*
 * Safe defensive YARA rules for Threat Protection signature layer.
 * Contains ONLY harmless test-file detection (EICAR) and structural/static pattern rules.
 * License: MIT (project-maintained rules).
 */

rule EICAR_Standard_Test_File
{
    meta:
        description = "Detects the harmless EICAR standard antivirus test string"
        severity = "critical"
        category = "test_signature"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule PDF_Embedded_JS_AutoAction
{
    meta:
        description = "Detects PDF combining explicit /S /JavaScript action syntax with /OpenAction or /Launch triggers"
        severity = "high"
        category = "suspicious_document"
    strings:
        $pdf_hdr = "%PDF-"
        $js_action = /\/S\s*\/(JavaScript|JS)\b/
        $act_open = /\/OpenAction\b/
        $act_launch = /\/Launch\b/
    condition:
        $pdf_hdr in (0..1024) and $js_action and ($act_open or $act_launch)
}

rule Office_Macro_AutoExec_Indicator
{
    meta:
        description = "Detects Office binary/XML containing VBA macro project and auto-exec markers"
        severity = "high"
        category = "macro_indicator"
    strings:
        $vba = "vbaProject.bin" ascii nocase
        $ole_vba = "_VBA_PROJECT" ascii
        $auto1 = "AutoOpen" ascii nocase
        $auto2 = "Document_Open" ascii nocase
        $auto3 = "Workbook_Open" ascii nocase
        $shell1 = "WScript.Shell" ascii nocase
        $shell2 = "PowerShell" ascii nocase
    condition:
        ($vba or $ole_vba) and (any of ($auto*) or any of ($shell*))
}

rule PE_UPX_Packer_Markers
{
    meta:
        description = "Detects common UPX packer section markers in PE files"
        severity = "medium"
        category = "packer"
    strings:
        $mz = "MZ"
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_sig = "UPX!" ascii
    condition:
        $mz at 0 and ($upx_sig or ($upx0 and $upx1))
}

rule Synthetic_Malware_Test_Pattern
{
    meta:
        description = "Detects harmless synthetic educational suspicious fixture pattern"
        severity = "high"
        category = "synthetic_test"
    strings:
        $banner = "SYNTHETIC EDUCATIONAL TEST FIXTURE" ascii
        $ps = "powershell" ascii nocase
        $eval = "eval(" ascii nocase
    condition:
        $banner and $ps and $eval
}
