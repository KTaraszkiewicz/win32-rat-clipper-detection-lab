from pathlib import Path

from tools.detection_validator import (
    evaluate_sigma_rule,
    evaluate_suricata_rules,
    evaluate_yara_offline,
    parse_sigma_rule,
    parse_suricata_rules,
    parse_yara_rules,
    run_all_validations,
)

ROOT = Path(__file__).resolve().parent.parent


def test_all_detection_rules_pass_tp_and_fp_suite() -> None:
    summary = run_all_validations(ROOT)
    assert summary["sigma_rules"] == 3
    assert summary["suricata_rules"] == 4
    assert summary["yara_rules"] == 2
    assert summary["tp_events_checked"] == 3
    assert summary["fp_events_checked"] == 5


def test_each_sigma_rule_maps_to_expected_sysmon_event() -> None:
    sigma_dir = ROOT / "detections" / "sigma"
    c2_rule = parse_sigma_rule(sigma_dir / "win_sysmon_rat_c2_port_10000.yml")
    log_rule = parse_sigma_rule(sigma_dir / "win_sysmon_clipper_log_artifact.yml")
    clip_rule = parse_sigma_rule(sigma_dir / "win_sysmon_clipboard_monitor.yml")

    assert evaluate_sigma_rule(
        c2_rule,
        {"EventID": 3, "Initiated": "true", "DestinationPort": 10000, "Image": "C:\\Users\\x\\a.exe"},
    )
    assert not evaluate_sigma_rule(
        c2_rule,
        {"EventID": 3, "Initiated": "true", "DestinationPort": 10000, "Image": "C:\\Users\\x\\node.exe"},
    )
    assert evaluate_sigma_rule(
        log_rule,
        {"EventID": 11, "TargetFilename": "C:\\Temp\\client_log.txt", "Image": "C:\\Temp\\a.exe"},
    )
    assert evaluate_sigma_rule(clip_rule, {"EventID": 24, "Image": "C:\\Temp\\klient.exe"})
    assert not evaluate_sigma_rule(clip_rule, {"EventID": 24, "Image": "C:\\Windows\\explorer.exe"})


def test_suricata_and_yara_offline_specificity() -> None:
    suricata_rules = parse_suricata_rules(ROOT / "detections" / "suricata" / "rat_c2_cleartext.rules")
    assert evaluate_suricata_rules(suricata_rules, "HEARTBEAT:HOST_USER_1") == [9001002]
    assert evaluate_suricata_rules(suricata_rules, "GET / HTTP/1.1") == []

    yara_rules = parse_yara_rules(ROOT / "detections" / "yara" / "win32_rat_clipper.yar")
    sample_src = (ROOT / "sample" / "src" / "klient.cpp").read_text("utf-8")
    benign_src = (ROOT / "tests" / "fixtures" / "benign_cpp_sample.cpp").read_text("utf-8")
    assert len(evaluate_yara_offline(yara_rules, sample_src)) == 2
    assert evaluate_yara_offline(yara_rules, benign_src) == []
