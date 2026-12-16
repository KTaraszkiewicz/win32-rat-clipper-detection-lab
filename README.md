# Win32 RAT & IBAN Clipper — Malware Analysis & Blue Team Detection Lab

[![Detection-as-Code CI](https://github.com/KTaraszkiewicz/win32-rat-clipper-detection-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/KTaraszkiewicz/win32-rat-clipper-detection-lab/actions/workflows/ci.yml)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-7%20Techniques-red.svg)](https://attack.mitre.org/)
[![Detections](https://img.shields.io/badge/Detections-YARA%20%7C%20Sigma%20%7C%20Suricata%20%7C%20Sysmon-blue.svg)](detections/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> [!CAUTION]
> **Defensive Research & Education Only:** This repository transforms an earlier academic Win32 C++ socket prototype (`127.0.0.1:10000`) into a **Blue Team Detection Engineering & DFIR Case Study**. Read [SECURITY_DISCLAIMER.md](SECURITY_DISCLAIMER.md) before inspecting `sample/src/`. Never compile or execute sample code outside an isolated virtual machine.

---

## Overview

Instead of treating an academic RAT/clipboard-hijacker assignment as raw offensive code, this lab demonstrates the complete **Blue Team / Detection Engineering lifecycle**:

1. **Static Malware Triage & Protocol Dissection** ([tools/static_triage.py](tools/static_triage.py), [Malware Analysis Report](docs/malware-analysis-report.md))
2. **Endpoint & Network Detection-as-Code** (`YARA`, `Sigma`, `Suricata`, `Sysmon XML`)
3. **Automated True-Positive / False-Positive Regression Testing** ([tools/detection_validator.py](tools/detection_validator.py), `pytest`, and real `yara` CLI verification in GitHub Actions CI)

---

## Detection Architecture

```mermaid
flowchart LR
    S["Archived Sample (sample/src/klient.cpp)"] --> TRI["Static Triage CLI (tools/static_triage.py)"]
    S --> YAR["YARA Rules (detections/yara/win32_rat_clipper.yar)"]
    S -. "Isolated VM Telemetry" .-> SYS["Sysmon Config (EID 1, 3, 11, 24)"]
    SYS --> SIG["Sigma Rules (detections/sigma/*.yml)"]
    S -. "Loopback TCP 10000" .-> SUR["Suricata IDS Rules (detections/suricata/)"]
    YAR --> VAL["Detection-as-Code Validator & CI (TP vs FP Fixtures)"]
    SIG --> VAL
    SUR --> VAL
```

---

## MITRE ATT&CK Coverage

| Tactic | Technique | Observed Behavior | Detection Artifact |
| :--- | :--- | :--- | :--- |
| **Command and Control** | `T1095` — Non-Application Layer Protocol | Cleartext Winsock TCP C2 on port `10000` (`CLIENT_CONNECT:`, 20s `HEARTBEAT:`) | [win_sysmon_rat_c2_port_10000.yml](detections/sigma/win_sysmon_rat_c2_port_10000.yml), [rat_c2_cleartext.rules](detections/suricata/rat_c2_cleartext.rules) |
| **Collection** | `T1115` — Clipboard Data | 100 ms `OpenClipboard` / `GetClipboardData` monitoring thread | [win_sysmon_clipboard_monitor.yml](detections/sigma/win_sysmon_clipboard_monitor.yml), [win32_rat_clipper.yar](detections/yara/win32_rat_clipper.yar) |
| **Impact** | `T1565` — Data Manipulation | Regex IBAN replacement via `EmptyClipboard` + `SetClipboardData` | [win32_rat_clipper.yar](detections/yara/win32_rat_clipper.yar), Suricata `sid:9001003` |
| **Collection** | `T1005` — Data from Local System | Arbitrary file read via `GETFILE` (`===FILE BEGIN:`) | Suricata `sid:9001004`, [static_triage.py](tools/static_triage.py) |
| **Collection** | `T1074.001` — Local Data Staging | Plaintext activity trail written to `client_log.txt` | [win_sysmon_clipper_log_artifact.yml](detections/sigma/win_sysmon_clipper_log_artifact.yml) |
| **Discovery** | `T1083` / `T1082` — File & System Discovery | `FindFirstFileA`, `GetComputerNameA`, `GlobalMemoryStatusEx` | [win32_rat_clipper.yar](detections/yara/win32_rat_clipper.yar), [static_triage.py](tools/static_triage.py) |

---

## Quickstart (100% Safe, Purely Static & Offline)

No compilation or execution of the C++ sample is required to run triage, validate detections, or execute tests.

```bash
# 1. Run static DFIR triage against the archived sample (or any PE strings dump)
python3 -m tools.static_triage sample/src/klient.cpp --format markdown

# 2. Validate all Sigma, Suricata, and YARA rules against True/False Positive fixtures
python3 -m tools.detection_validator

# 3. Run full unit & regression test suite
python3 -m pytest -v

# 4. Verify with real YARA CLI (Linux / macOS)
yara detections/yara/win32_rat_clipper.yar sample/src/klient.cpp
yara detections/yara/win32_rat_clipper.yar tests/fixtures/benign_cpp_sample.cpp
```

---

## Repository Structure

```text
win32-rat-clipper-detection-lab/
├── .github/workflows/ci.yml              # Real YARA CLI TP/FP verification, ruff, validator, pytest
├── detections/
│   ├── yara/win32_rat_clipper.yar        # Protocol & Win32 clipboard-hijacker API heuristics
│   ├── sigma/                            # Sysmon EID 3, 11, 24 rules mapped to MITRE ATT&CK
│   └── suricata/rat_c2_cleartext.rules   # Cleartext TCP C2 & IBAN clipper IDS signatures
├── telemetry/
│   └── sysmon-lab-config.xml             # Targeted Sysmon 4.90 lab configuration
├── tools/
│   ├── static_triage.py                  # Pure-Python static IOC & MITRE ATT&CK triage CLI
│   └── detection_validator.py            # Offline Sigma/Suricata/YARA TP-vs-FP validator
├── tests/
│   ├── fixtures/                         # Benign C++ baseline, Sysmon JSON, and C2 stream fixtures
│   └── test_*.py                         # Pytest suite (static triage, rules, Sysmon XML)
├── sample/
│   ├── README.md                         # Isolated handling guidelines
│   └── src/                              # Unmodified academic loopback prototype (127.0.0.1)
├── docs/
│   ├── malware-analysis-report.md        # Full DFIR dissection & declared-vs-implemented audit
│   └── detection-engineering-guide.md    # False positive tuning & isolated VM testing guide
├── SECURITY_DISCLAIMER.md
└── LICENSE
```

---

## Documentation
- [Malware Analysis & DFIR Triage Report](docs/malware-analysis-report.md)
- [Detection Engineering & False Positive Tuning Guide](docs/detection-engineering-guide.md)
- [Security, Ethical, and Legal Disclaimer](SECURITY_DISCLAIMER.md)

## License
Licensed under the MIT License — see [LICENSE](LICENSE).
