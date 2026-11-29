import "pe"

rule PE_Triage_Suspicious_Process_Injection_APIs
{
    meta:
        description = "Multiple process-memory or remote-thread API indicators"
        category = "process_injection"
        severity = "medium"
        author = "PE Analyzer supplemental rules"

    strings:
        $api1 = "VirtualAllocEx" ascii wide
        $api2 = "WriteProcessMemory" ascii wide
        $api3 = "CreateRemoteThread" ascii wide
        $api4 = "NtWriteVirtualMemory" ascii wide
        $api5 = "NtCreateThreadEx" ascii wide
        $api6 = "QueueUserAPC" ascii wide

    condition:
        uint16(0) == 0x5A4D and 2 of ($api*)
}

rule PE_Triage_Dynamic_API_Resolution
{
    meta:
        description = "Indicators commonly associated with dynamic API resolution"
        category = "evasion_or_dynamic_loading"
        severity = "low"
        author = "PE Analyzer supplemental rules"
        note = "GetProcAddress/LoadLibrary* also appear in many legitimate runtimes (Rust, Electron, Delphi); treat as weak signal."

    strings:
        $a1 = "GetProcAddress" ascii wide
        $a2 = "LoadLibraryA" ascii wide
        $a3 = "LoadLibraryW" ascii wide
        $a4 = "LdrGetProcedureAddress" ascii wide
        $a5 = "GetModuleHandleA" ascii wide
        $a6 = "GetModuleHandleW" ascii wide

    condition:
        uint16(0) == 0x5A4D and 3 of ($a*)
}

rule PE_Triage_Credential_Access_Strings
{
    meta:
        description = "Credential and browser-data related strings"
        category = "credential_access"
        severity = "medium"
        author = "PE Analyzer supplemental rules"
        note = "Chromium-based apps (including Electron) legitimately embed some of these strings; correlate with imports."

    strings:
        $s1 = "Login Data" ascii wide
        $s2 = "Local State" ascii wide
        $s3 = "key4.db" ascii wide
        $s4 = "logins.json" ascii wide
        $s5 = "CryptUnprotectData" ascii wide
        $s6 = "CredEnumerateW" ascii wide
        $s7 = "VaultEnumerateVaults" ascii wide
        $s8 = "Chrome\\User Data" ascii wide

    condition:
        uint16(0) == 0x5A4D and 2 of ($s*)
}

rule PE_Triage_Persistence_Registry_Or_Scheduled_Task
{
    meta:
        description = "Registry autorun or scheduled-task related indicators"
        category = "persistence"
        severity = "low"
        author = "PE Analyzer supplemental rules"

    strings:
        $r1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $r2 = "CurrentVersion\\RunOnce" ascii wide
        $r3 = "schtasks" ascii wide nocase
        $r4 = "Task Scheduler" ascii wide
        $r5 = "CreateServiceW" ascii wide
        $r6 = "OpenSCManagerW" ascii wide

    condition:
        uint16(0) == 0x5A4D and 2 of ($r*)
}

rule PE_Triage_PowerShell_Execution_Indicators
{
    meta:
        description = "PowerShell execution or encoded-command indicators"
        category = "script_execution"
        severity = "low"
        author = "PE Analyzer supplemental rules"

    strings:
        $p1 = "powershell" ascii wide nocase
        $p2 = "-EncodedCommand" ascii wide nocase
        $p3 = "FromBase64String" ascii wide
        $p4 = "DownloadString" ascii wide
        $p5 = "Invoke-Expression" ascii wide nocase
        $p6 = "IEX(" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and 2 of ($p*)
}

rule PE_Triage_Ransom_Note_Indicators
{
    meta:
        description = "Ransom-note wording indicators"
        category = "ransomware"
        severity = "medium"
        author = "PE Analyzer supplemental rules"

    strings:
        $n1 = "your files have been encrypted" ascii wide nocase
        $n2 = "decrypt your files" ascii wide nocase
        $n3 = "bitcoin" ascii wide nocase
        $n4 = "restore your files" ascii wide nocase
        $n5 = "personal decryption key" ascii wide nocase
        $n6 = "pay the ransom" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and 2 of ($n*)
}

rule PE_Triage_Packer_And_Obfuscation_Markers
{
    meta:
        description = "Packer or protector markers corroborated by PE structure (section names), not loose substrings"
        category = "packing_or_protection"
        severity = "low"
        author = "PE Analyzer supplemental rules"
        note = "Requires structural evidence: known packer section names from the PE section table, a position-anchored UPX! magic, or the Enigma Protector branding. Loose substrings like 'MPRESS' inside 'COMPRESSION_ERROR' no longer trigger this rule."

    strings:
        $upx_magic = "UPX!" ascii
        $enigma = "Enigma Protector" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and pe.is_pe and
        (
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name matches /^UPX[0-2]$/i or
                pe.sections[i].name matches /^MPRESS[12]$/i or
                pe.sections[i].name matches /^\.(aspack|adata)$/i or
                pe.sections[i].name matches /^\.(themida|winlice)$/i or
                pe.sections[i].name matches /^\.vmp[0-1]$/i or
                pe.sections[i].name matches /^\.(enigma1|enigma2)$/i
            )
            or ($upx_magic in (0x40 .. 0x1000))
            or ($enigma)
        )
}

rule PE_Triage_Network_And_URL_Indicators
{
    meta:
        description = "Network communication indicators embedded in a PE"
        category = "network"
        severity = "informational"
        author = "PE Analyzer supplemental rules"

    strings:
        $u1 = "http://" ascii wide nocase
        $u2 = "https://" ascii wide nocase
        $u3 = "WinHttpOpen" ascii wide
        $u4 = "InternetOpenA" ascii wide
        $u5 = "InternetOpenW" ascii wide
        $u6 = "WSAStartup" ascii wide
        $u7 = "URLDownloadToFile" ascii wide

    condition:
        uint16(0) == 0x5A4D and 2 of ($u*)
}

rule PE_Triage_Rust_Framework_Indicators
{
    meta:
        description = "Rust toolchain or runtime strings"
        category = "framework_fingerprint"
        severity = "informational"
        author = "PE Analyzer supplemental rules"

    strings:
        $r1 = "\\.cargo\\registry" ascii wide
        $r2 = "rustc" ascii wide nocase
        $r3 = "panicked at" ascii wide
        $r4 = "alloc::" ascii wide
        $r5 = "core::" ascii wide

    condition:
        uint16(0) == 0x5A4D and 2 of ($r*)
}

rule PE_Triage_Electron_Tauri_Indicators
{
    meta:
        description = "Electron or Tauri framework strings"
        category = "framework_fingerprint"
        severity = "informational"
        author = "PE Analyzer supplemental rules"
        note = "Substrings only; the analyzer's framework_fingerprints section does the tiered confirmation (registry crate paths vs bare substrings)."

    strings:
        $e1 = "electron" ascii wide nocase
        $e2 = "app.asar" ascii wide nocase
        $e3 = "tauri" ascii wide nocase
        $e4 = "wry" ascii wide nocase
        $e5 = "WebView2" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and 2 of ($e*)
}

rule PE_Triage_Embedded_PE_Signature
{
    meta:
        description = "Contains another MZ/PE header signature somewhere in the file"
        category = "embedded_content"
        severity = "informational"
        author = "PE Analyzer supplemental rules"

    strings:
        $mz = { 4D 5A }
        $pe = "PE\x00\x00"

    condition:
        uint16(0) == 0x5A4D and
        for any i in (1..#mz) : (
            @mz[i] > 0x40 and
            @mz[i] < filesize - 0x100 and
            $pe in (@mz[i]..@mz[i] + 0x100)
        )
}
