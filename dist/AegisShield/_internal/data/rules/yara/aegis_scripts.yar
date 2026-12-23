// Aegis Shield bundled rules: script, macro and shortcut downloaders.
// Patterns use regex character classes such as [S] so that this rule file never matches itself.
rule Aegis_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download cradle: downloads code and runs it in memory"
        tag = "Downloader"
        score = 30
        author = "Aegis Shield"
    strings:
        $dl1 = /\.Download[S]tring\s*\(/ nocase
        $dl2 = /\.Download[D]ata\s*\(/ nocase
        $dl3 = /Invoke-[W]ebRequest|\bIw[r]\s/ nocase
        $dl4 = /Net\.Web[C]lient/ nocase
        $ex1 = /\bI[E]X\b|Invoke-E[x]pression/ nocase
        $ex2 = /\[Scriptblock\]::Creat[e]/ nocase
    condition:
        filesize < 20MB and any of ($dl*) and any of ($ex*)
}

rule Aegis_Office_AutoExec_Shell
{
    meta:
        description = "Office macro that runs automatically and starts programs or downloads files"
        tag = "Downloader"
        score = 25
        author = "Aegis Shield"
    strings:
        $auto1 = /\b(Auto_?Ope[n]|Document_?Ope[n]|Workbook_?Ope[n]|AutoExe[c]|Document_?Clos[e])\b/ nocase
        $sh1 = /\bShel[l]\s*[\( ]/ nocase
        $sh2 = /WScript\.Shel[l]/ nocase
        $sh3 = /URLDownloadToFil[e]/ nocase
        $sh4 = /Shell\.Applicatio[n]/ nocase
        $sh5 = /Win32_Proces[s]/ nocase
        $sh6 = /\bpowershel[l]/ nocase
    condition:
        filesize < 20MB and any of ($auto*) and any of ($sh*)
}

rule Aegis_LNK_Runs_PowerShell
{
    meta:
        description = "Windows shortcut (.lnk) that launches PowerShell or a script host"
        tag = "Downloader"
        score = 15
        author = "Aegis Shield"
    strings:
        $ps = "powershell" wide nocase
        $mshta = "mshta" wide nocase
        $ws = "wscript" wide nocase
    condition:
        uint32(0) == 0x0000004C and uint32(4) == 0x00021401 and any of them
}
