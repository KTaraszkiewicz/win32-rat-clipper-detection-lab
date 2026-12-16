#!/usr/bin/env python3
"""Pure static triage analyzer for C++ prototypes or extracted PE strings."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

API_CAPABILITIES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "clipboard_hijack": (
        "T1115",
        "Clipboard Data & Hijacking",
        ("OpenClipboard", "GetClipboardData", "EmptyClipboard", "SetClipboardData"),
    ),
    "raw_c2_winsock": (
        "T1095",
        "Non-Application Layer Protocol (Winsock TCP)",
        ("WSAStartup", "socket", "connect", "recv", "send"),
    ),
    "file_discovery": (
        "T1083",
        "File and Directory Discovery",
        ("FindFirstFileA", "FindNextFileA", "FindClose"),
    ),
    "system_discovery": (
        "T1082",
        "System Information Discovery",
        ("GetSystemInfo", "GlobalMemoryStatusEx", "GetComputerNameA", "GetUserNameA"),
    ),
    "process_discovery": (
        "T1057",
        "Process Discovery",
        ("CreateToolhelp32Snapshot", "Process32First", "Process32Next"),
    ),
    "data_staged_local": (
        "T1005",
        "Data from Local System",
        ("GetFileContent", "===FILE BEGIN:", "GETFILE"),
    ),
}

C2_PROTOCOL_MARKERS = (
    "CLIENT_CONNECT:",
    "HEARTBEAT:",
    "CLIPBOARD_START",
    "CLIPBOARD_STOP",
    "===FILE BEGIN:",
    "PONG from",
)

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
PORT_DEFINE_RE = re.compile(r"#define\s+\w*PORT\w*\s+(\d+)")
IBAN_LITERAL_RE = re.compile(r"\b[A-Z]{2}\d{24,34}\b")
IBAN_REGEX_MARKER_RE = re.compile(r"\[A-Z\]\{2\}.*?24,34")
LOG_FILE_RE = re.compile(r"[A-Za-z0-9_.-]*log[A-Za-z0-9_.-]*\.txt", re.IGNORECASE)


@dataclass(frozen=True)
class TriageReport:
    target: str
    sha256: str
    size_bytes: int
    risk_level: str
    risk_score: int
    matched_apis: dict[str, list[str]]
    mitre_techniques: list[dict[str, str]]
    c2_markers: list[str]
    ipv4_indicators: list[str]
    ports: list[int]
    iban_indicators: list[str]
    file_artifacts: list[str]


def analyze_artifact(path: Path) -> TriageReport:
    """Statically analyze a source file or extracted binary strings dump."""
    raw_bytes = path.read_bytes()
    text = raw_bytes.decode("utf-8", errors="replace")
    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    matched_apis: dict[str, list[str]] = {}
    mitre_techniques: list[dict[str, str]] = []
    score = 0

    for cap_name, (tid, tname, tokens) in API_CAPABILITIES.items():
        hits = [tok for tok in tokens if tok in text]
        if len(hits) >= 2 or (cap_name == "process_discovery" and "CreateToolhelp32Snapshot" in hits):
            matched_apis[cap_name] = hits
            mitre_techniques.append({"id": tid, "name": tname})
            score += 15

    c2_markers = [marker for marker in C2_PROTOCOL_MARKERS if marker in text]
    if c2_markers:
        score += min(25, len(c2_markers) * 5)

    iban_hits = sorted(set(IBAN_LITERAL_RE.findall(text)))
    if IBAN_REGEX_MARKER_RE.search(text):
        iban_hits.append("regex:[A-Z]{2}\\d{24,34}")
    if iban_hits:
        mitre_techniques.append({"id": "T1565", "name": "Data Manipulation (IBAN Substitution)"})
        score += 20

    ipv4_indicators = sorted(set(IPV4_RE.findall(text)))
    ports = sorted({int(p) for p in PORT_DEFINE_RE.findall(text)})
    file_artifacts = sorted(set(LOG_FILE_RE.findall(text)))
    if file_artifacts:
        mitre_techniques.append({"id": "T1074.001", "name": "Local Data Staging"})
        score += 5

    # Deduplicate MITRE entries preserving order
    seen_ids: set[str] = set()
    unique_mitre: list[dict[str, str]] = []
    for item in mitre_techniques:
        if item["id"] not in seen_ids:
            seen_ids.add(item["id"])
            unique_mitre.append(item)

    score = min(100, score)
    if score >= 75:
        risk_level = "CRITICAL"
    elif score >= 45:
        risk_level = "HIGH"
    elif score >= 20:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return TriageReport(
        target=str(path),
        sha256=sha256,
        size_bytes=len(raw_bytes),
        risk_level=risk_level,
        risk_score=score,
        matched_apis=matched_apis,
        mitre_techniques=unique_mitre,
        c2_markers=c2_markers,
        ipv4_indicators=ipv4_indicators,
        ports=ports,
        iban_indicators=iban_hits,
        file_artifacts=file_artifacts,
    )


def format_markdown(report: TriageReport) -> str:
    """Render TriageReport as structured Markdown for DFIR case notes."""
    lines = [
        "# Static Triage Report",
        f"- **Target:** `{report.target}`",
        f"- **SHA256:** `{report.sha256}`",
        f"- **Size:** `{report.size_bytes}` bytes",
        f"- **Risk Assessment:** **{report.risk_level}** (`{report.risk_score}/100`)",
        "",
        "## MITRE ATT&CK Mapping",
    ]
    if report.mitre_techniques:
        for tech in report.mitre_techniques:
            lines.append(f"- `{tech['id']}` — {tech['name']}")
    else:
        lines.append("- None detected")

    lines.extend(["", "## Extracted Indicators (IOCs)"])
    lines.append(f"- **IPv4 literals:** {', '.join(report.ipv4_indicators) or 'None'}")
    lines.append(f"- **Configured TCP ports:** {', '.join(map(str, report.ports)) or 'None'}")
    lines.append(f"- **C2 protocol markers:** {', '.join(report.c2_markers) or 'None'}")
    lines.append(f"- **IBAN / clipper indicators:** {', '.join(report.iban_indicators) or 'None'}")
    lines.append(f"- **Local log artifacts:** {', '.join(report.file_artifacts) or 'None'}")

    lines.extend(["", "## Suspicious API Groups"])
    if report.matched_apis:
        for group, apis in report.matched_apis.items():
            lines.append(f"- **{group}:** `{', '.join(apis)}`")
    else:
        lines.append("- None detected")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Static DFIR triage analyzer")
    parser.add_argument("target", help="Path to source or strings artifact")
    parser.add_argument("--format", choices=["json", "markdown"], default="markdown")
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    if not target_path.is_file():
        print(f"Error: file not found: {target_path}", file=sys.stderr)
        return 1

    report = analyze_artifact(target_path)
    if args.format == "json":
        print(json.dumps(asdict(report), indent=2))
    else:
        print(format_markdown(report), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
