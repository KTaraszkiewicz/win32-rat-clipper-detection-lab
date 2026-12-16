# Detection Engineering & False Positive Tuning Guide

This guide documents how each detection rule in `detections/` was engineered, tested against True Positive / False Positive fixtures, and tuned for enterprise Blue Team environments.

---

## 1. Detection-as-Code Lifecycle

```text
Static/Code Analysis (klient.cpp)
   -> Telemetry Design (telemetry/sysmon-lab-config.xml)
      -> Authoring (YARA + Sigma + Suricata)
         -> Automated TP/FP Regression (tools/detection_validator.py + GitHub Actions yara CLI)
```

Every rule in this repository is validated against both **True Positive** evidence (derived from `sample/src/klient.cpp`) and **False Positive** baselines (`tests/fixtures/benign_cpp_sample.cpp`, `sysmon_fp_events.json`, `network_fp_streams.json`).

---

## 2. False Positive Tuning Notes per Rule

### A. YARA (`detections/yara/win32_rat_clipper.yar`)
1. **`Win32_RAT_IBAN_Clipper_Protocol`**
   - *Design choice:* Requires **at least 3** distinct C2 protocol strings **AND** at least 1 clipper/log artifact. A legitimate banking app containing an IBAN regex alone will not trigger; a plain TCP echo client will not trigger.
2. **`Win32_Clipboard_Hijacker_API_Heuristic`**
   - *Design choice:* Requires **all 4** clipboard mutation APIs (`OpenClipboard`, `GetClipboardData`, `EmptyClipboard`, `SetClipboardData`) **AND** at least 3 Winsock APIs **AND** host/file discovery APIs. Legitimate clipboard managers rarely bundle raw `WSAStartup`/`connect`/`recv`/`send`, while standard Winsock clients (`benign_cpp_sample.cpp`) lack clipboard APIs.

### B. Sigma (`detections/sigma/`)
1. **`win_sysmon_rat_c2_port_10000.yml` (Sysmon EID 3)**
   - *Tuning:* Scopes `DestinationPort: 10000` strictly to `Initiated: 'true'` and user-writable `Image` paths (`\Users\`, `\Temp\`, `\Downloads\`, `\Desktop\`), while filtering known tools such as `node.exe` and `webmin.exe`.
2. **`win_sysmon_clipper_log_artifact.yml` (Sysmon EID 11)**
   - *Tuning:* Excludes `C:\Windows\System32\` and `C:\Program Files\` to suppress legacy installer/client debug logs.
3. **`win_sysmon_clipboard_monitor.yml` (Sysmon EID 24)**
   - *Tuning:* Baseline-excludes common legitimate clipboard producers (`explorer.exe`, `rdpclip.exe`, `Code.exe`, `chrome.exe`, `msedge.exe`, `firefox.exe`). In production, extend `filter_trusted_apps` with approved password managers (e.g., `KeePass.exe`, `1Password.exe`) signed by verified publishers.

### C. Suricata (`detections/suricata/rat_c2_cleartext.rules`)
- *Tuning:* Uses `flow:established,to_server` / `to_client` with `depth:64` (or `depth:128` for `===FILE BEGIN:`) so signatures inspect only the start of stream segments without scanning bulk payloads.

---

## 3. Running Telemetry Validation in an Isolated Windows Lab VM

1. **Snapshot an isolated Windows 10/11 VM** with Host-Only networking (no internet route).
2. Install Sysmon with the lab configuration:
   ```powershell
   sysmon64.exe -accepteula -i telemetry\sysmon-lab-config.xml
   ```
3. Run the lab binary only inside that VM and inspect generated logs in **Event Viewer**:
   `Applications and Services Logs -> Microsoft -> Windows -> Sysmon -> Operational` (filter for Event IDs `1`, `3`, `11`, `24`).
4. Export EVTX logs and verify your Sigma/YARA rules offline before restoring the clean VM snapshot.
