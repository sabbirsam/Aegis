// Aegis Shield bundled rules: executable packers (signal only; packing alone is not malicious).
rule Aegis_Packer_UPX
{
    meta:
        description = "Windows executable packed with UPX"
        tag = "Packed"
        score = 8
        author = "Aegis Shield"
    strings:
        $s0 = { 55 50 58 30 00 00 00 00 }   // section name UPX0 (padded)
        $s1 = { 55 50 58 31 00 00 00 00 }   // section name UPX1 (padded)
        $magic = { 55 50 58 21 }            // UPX! block marker
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        ( ($s0 in (0..1024) and $s1 in (0..1024)) or ($magic in (0..4096) and $s1 in (0..1024)) )
}
