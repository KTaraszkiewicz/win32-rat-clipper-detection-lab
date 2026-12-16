# Security, Ethical, and Legal Disclaimer

This repository (`win32-rat-clipper-detection-lab`) is published **strictly for defensive security research, malware analysis education, and Blue Team detection engineering**.

## Scope and Intent
- The archived C++ prototype inside `sample/src/` originates from an academic networking assignment, bound exclusively to local loopback (`127.0.0.1:10000`), and is preserved **unmodified** solely as an authentic reference artifact for developing and regression-testing YARA, Sigma, Suricata, and Sysmon detections.
- **No offensive enhancements** are developed or accepted in this repository.
- All Python tooling in `tools/` performs **purely static analysis** and **offline rule validation**—it never compiles, executes, or deploys binary payloads.

## Safe Handling Guidelines
1. **Never** run or compile files from `sample/src/` on a production workstation or connected corporate network.
2. Any dynamic telemetry validation (such as Sysmon or Wireshark capture) must be conducted inside an **isolated, air-gapped virtual machine** using host-only networking (`127.0.0.1`).
3. Unauthorized deployment of remote access or clipboard-tampering software against systems you do not own or lack explicit written authorization to test is illegal and strictly prohibited.
