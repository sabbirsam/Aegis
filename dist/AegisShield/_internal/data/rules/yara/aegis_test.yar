// Aegis Shield bundled rules: test files.
// The EICAR string is written as two hex halves so this file never contains the contiguous test
// string (other anti-malware products would otherwise quarantine Aegis' own rule files).
rule Aegis_EICAR_Test_File
{
    meta:
        description = "EICAR anti-malware test file (harmless test signature)"
        threat_name = "EICAR-Test-File"
        category = "test-file"
        confidence = "high"
        score = 100
        author = "Aegis Shield"
    strings:
        $h1 = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D }
        $h2 = { 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        filesize < 4096 and for any i in (1..#h1) : ( $h2 at @h1[i] + 34 )
}
