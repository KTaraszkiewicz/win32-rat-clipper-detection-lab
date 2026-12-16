/*
    YARA Detection Rules for Win32 RAT & IBAN Clipboard Hijacker Case Study
    Author: Krzysztof Taraszkiewicz
    Scope: Defensive analysis & Blue Team detection engineering only
*/

rule Win32_RAT_IBAN_Clipper_Protocol {
    meta:
        description = "Detects C2 protocol markers and IBAN clipboard hijacker indicators from Win32 RAT case study"
        author = "Krzysztof Taraszkiewicz"
        date = "2026-12-16"
        mitre_attack = "T1095, T1115, T1565"
        severity = "high"
        reference = "https://github.com/KTaraszkiewicz/win32-rat-clipper-detection-lab"

    strings:
        $c2_connect = "CLIENT_CONNECT:" ascii wide
        $c2_hb      = "HEARTBEAT:" ascii wide
        $c2_clip    = "CLIPBOARD_START " ascii wide
        $c2_file    = "===FILE BEGIN:" ascii wide
        $c2_pong    = "PONG from " ascii wide
        $log_file   = "client_log.txt" ascii wide
        $iban_demo  = "PL12345678901234567890123456" ascii wide
        $iban_src   = "[A-Z]{2}\\\\d{24,34}" ascii
        $iban_bin   = "[A-Z]{2}\\d{24,34}" ascii wide

    condition:
        3 of ($c2_*) and 1 of ($log_file, $iban_demo, $iban_src, $iban_bin)
}

rule Win32_Clipboard_Hijacker_API_Heuristic {
    meta:
        description = "Behavioral API heuristic detecting Win32 binaries combining clipboard tampering, Winsock C2, and host discovery"
        author = "Krzysztof Taraszkiewicz"
        date = "2026-12-16"
        mitre_attack = "T1115, T1095, T1082, T1083"
        severity = "medium"

    strings:
        $clip_open  = "OpenClipboard" ascii wide
        $clip_get   = "GetClipboardData" ascii wide
        $clip_empty = "EmptyClipboard" ascii wide
        $clip_set   = "SetClipboardData" ascii wide

        $net_wsa    = "WSAStartup" ascii wide
        $net_conn   = "connect" ascii wide
        $net_recv   = "recv" ascii wide
        $net_send   = "send" ascii wide

        $disc_file  = "FindFirstFileA" ascii wide
        $disc_host  = "GetComputerNameA" ascii wide
        $disc_proc  = "CreateToolhelp32Snapshot" ascii wide

    condition:
        all of ($clip_*) and 3 of ($net_*) and 1 of ($disc_*)
}
