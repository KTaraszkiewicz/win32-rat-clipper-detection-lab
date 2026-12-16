from pathlib import Path

from tools.static_triage import analyze_artifact, format_markdown

ROOT = Path(__file__).resolve().parent.parent


def test_static_triage_true_positive_on_sample() -> None:
    report = analyze_artifact(ROOT / "sample" / "src" / "klient.cpp")

    assert report.risk_level == "CRITICAL"
    assert report.risk_score >= 85
    assert 10000 in report.ports
    assert "127.0.0.1" in report.ipv4_indicators
    assert "client_log.txt" in report.file_artifacts
    assert "PL12345678901234567890123456" in report.iban_indicators

    mitre_ids = {t["id"] for t in report.mitre_techniques}
    assert {"T1115", "T1095", "T1083", "T1082", "T1565", "T1005", "T1074.001"}.issubset(mitre_ids)

    md = format_markdown(report)
    assert "## MITRE ATT&CK Mapping" in md
    assert "CRITICAL" in md


def test_static_triage_benign_baseline_low_noise() -> None:
    report = analyze_artifact(ROOT / "tests" / "fixtures" / "benign_cpp_sample.cpp")

    assert report.risk_level == "LOW"
    assert "clipboard_hijack" not in report.matched_apis
    assert report.c2_markers == []
    assert report.iban_indicators == []
