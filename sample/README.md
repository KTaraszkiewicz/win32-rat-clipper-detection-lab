# Archived Academic Sample (`sample/src/`)

> [!CAUTION]
> **Defensive Analysis Artifact Only:** The source files in `sample/src/` (`klient.cpp`, `serwer.cpp`, `serwerGUI.cpp`) are preserved unmodified from an academic client-server socket assignment (`127.0.0.1:10000`) exclusively to validate Blue Team detection rules (**YARA**, **Sigma**, **Suricata**, and **Sysmon**) and static triage tooling.

## Handling Rules
- Do **not** compile or execute these files outside a dedicated, network-isolated lab VM.
- The hardcoded target address in `klient.cpp` is `127.0.0.1` (`DEFAULT_PORT 10000`), and the demo IBAN string is a synthetic placeholder (`PL12345678901234567890123456`).
- See [SECURITY_DISCLAIMER.md](../SECURITY_DISCLAIMER.md) and the full technical breakdown in [Malware Analysis Report](../docs/malware-analysis-report.md).
