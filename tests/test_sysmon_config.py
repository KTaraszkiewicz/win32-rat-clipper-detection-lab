import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_sysmon_lab_config_valid_xml_and_events() -> None:
    xml_path = ROOT / "telemetry" / "sysmon-lab-config.xml"
    tree = ET.parse(xml_path)
    root = tree.getroot()

    assert root.tag == "Sysmon"
    assert root.attrib.get("schemaversion") == "4.90"

    event_filtering = root.find("EventFiltering")
    assert event_filtering is not None

    rule_groups = {rg.attrib.get("name"): rg for rg in event_filtering.findall("RuleGroup")}
    assert {"ProcessCreate_Lab", "NetworkConnect_Lab", "FileCreate_Lab", "ClipboardChange_Lab"}.issubset(
        rule_groups.keys()
    )
    xml_text = xml_path.read_text(encoding="utf-8")
    assert "10000" in xml_text
    assert "client_log.txt" in xml_text
    assert "ClipboardChange" in xml_text
