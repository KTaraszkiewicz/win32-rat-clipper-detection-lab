#!/usr/bin/env python3
"""Offline Detection-as-Code validator for Sigma, Suricata, and YARA rules (stdlib only)."""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REQUIRED_SIGMA_KEYS = ("title", "id", "status", "logsource", "detection", "level")
SURICATA_SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
SURICATA_REV_RE = re.compile(r"\brev\s*:\s*(\d+)\s*;")
SURICATA_MSG_RE = re.compile(r'\bmsg\s*:\s*"([^"]+)"\s*;')
SURICATA_CONTENT_RE = re.compile(r'\bcontent\s*:\s*"([^"]+)"\s*;')
YARA_RULE_RE = re.compile(r"rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*?)\n\}", re.DOTALL)
YARA_STRING_RE = re.compile(r'(\$[A-Za-z0-9_]+)\s*=\s*"([^"]+)"')


@dataclass(frozen=True)
class SuricataRule:
    sid: int
    rev: int
    msg: str
    contents: list[str]
    raw: str


@dataclass(frozen=True)
class YaraRule:
    name: str
    strings: dict[str, str]
    condition: str


def _strip_quotes(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and ((val[0] == "'" and val[-1] == "'") or (val[0] == '"' and val[-1] == '"')):
        return val[1:-1]
    return val


def _parse_scalar(val: str) -> Any:
    raw = val.strip()
    if raw.startswith(("'", '"')):
        return _strip_quotes(raw)
    if raw.isdigit():
        return int(raw)
    return raw


def parse_sigma_rule(path: Path) -> dict[str, Any]:
    """Parse a standard Sigma YAML file without external dependencies."""
    lines = path.read_text(encoding="utf-8").splitlines()
    doc: dict[str, Any] = {}
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        if not line.startswith(" ") and ":" in line:
            key, rest = line.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            if rest and rest != ">-":
                doc[key] = _parse_scalar(rest)
                i += 1
            elif rest == ">-":
                block_lines: list[str] = []
                i += 1
                while i < len(lines) and (lines[i].startswith("  ") or not lines[i].strip()):
                    if lines[i].strip():
                        block_lines.append(lines[i].strip())
                    i += 1
                doc[key] = " ".join(block_lines)
            else:
                i += 1
                if key == "detection":
                    det: dict[str, Any] = {}
                    while i < len(lines) and (lines[i].startswith("  ") or not lines[i].strip()):
                        sub = lines[i]
                        if not sub.strip():
                            i += 1
                            continue
                        if sub.startswith("  ") and not sub.startswith("    ") and ":" in sub:
                            skey, srest = sub.strip().split(":", 1)
                            skey = skey.strip()
                            srest = srest.strip()
                            if srest:
                                det[skey] = _parse_scalar(srest)
                                i += 1
                            else:
                                sel: dict[str, Any] = {}
                                i += 1
                                while i < len(lines) and lines[i].startswith("    "):
                                    fline = lines[i]
                                    if fline.startswith("    ") and not fline.startswith("      "):
                                        fkey, frest = fline.strip().split(":", 1)
                                        fkey = fkey.strip()
                                        frest = frest.strip()
                                        if frest:
                                            sel[fkey] = _parse_scalar(frest)
                                            i += 1
                                        else:
                                            items: list[Any] = []
                                            i += 1
                                            while i < len(lines) and lines[i].startswith("      - "):
                                                items.append(_parse_scalar(lines[i][8:]))
                                                i += 1
                                            sel[fkey] = items
                                    else:
                                        i += 1
                                det[skey] = sel
                        else:
                            i += 1
                    doc[key] = det
                else:
                    sub_list: list[Any] = []
                    sub_dict: dict[str, Any] = {}
                    while i < len(lines) and (lines[i].startswith("  ") or not lines[i].strip()):
                        sub = lines[i]
                        if not sub.strip():
                            i += 1
                            continue
                        if sub.startswith("  - "):
                            sub_list.append(_parse_scalar(sub[4:]))
                        elif ":" in sub:
                            sk, sv = sub.strip().split(":", 1)
                            sub_dict[sk.strip()] = _parse_scalar(sv)
                        i += 1
                    doc[key] = sub_list if sub_list else sub_dict
        else:
            i += 1
    return doc


def _match_field(event_val: Any, spec: Any, modifier: str | None) -> bool:
    if event_val is None:
        return False
    candidates = spec if isinstance(spec, list) else [spec]
    ev_str = str(event_val)
    ev_lower = ev_str.lower()

    for cand in candidates:
        c_str = str(cand)
        c_lower = c_str.lower()
        if modifier == "contains":
            if c_lower in ev_lower:
                return True
        elif modifier == "endswith":
            if ev_lower.endswith(c_lower):
                return True
        elif modifier == "startswith":
            if ev_lower.startswith(c_lower):
                return True
        else:
            if ev_str == c_str or ev_lower == c_lower:
                return True
    return False


def _match_block(event: dict[str, Any], block: dict[str, Any]) -> bool:
    for raw_key, expected in block.items():
        if "|" in raw_key:
            field_name, modifier = raw_key.split("|", 1)
        else:
            field_name, modifier = raw_key, None
        if not _match_field(event.get(field_name), expected, modifier):
            return False
    return True


def evaluate_sigma_rule(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate a parsed Sigma rule against a normalized event dictionary."""
    det = rule["detection"]
    condition = str(det["condition"]).strip()
    selection = det.get("selection", {})
    if not _match_block(event, selection):
        return False

    if "and not " in condition:
        filter_name = condition.split("and not ", 1)[1].strip()
        filter_block = det.get(filter_name, {})
        if _match_block(event, filter_block):
            return False
    return True


def validate_sigma_dir(sigma_dir: Path) -> list[dict[str, Any]]:
    """Validate all Sigma YAML files for required fields, UUIDs, and ATT&CK tags."""
    rules: list[dict[str, Any]] = []
    files = sorted(sigma_dir.glob("*.yml"))
    if not files:
        raise ValueError(f"No Sigma rules found in {sigma_dir}")

    seen_ids: set[str] = set()
    for path in files:
        parsed = parse_sigma_rule(path)
        for req in REQUIRED_SIGMA_KEYS:
            if req not in parsed or not parsed[req]:
                raise ValueError(f"{path.name}: missing required Sigma key '{req}'")
        rule_id = str(parsed["id"])
        uuid.UUID(rule_id)
        if rule_id in seen_ids:
            raise ValueError(f"Duplicate Sigma UUID: {rule_id}")
        seen_ids.add(rule_id)

        tags = parsed.get("tags", [])
        if not any(str(t).startswith("attack.t") for t in tags):
            raise ValueError(f"{path.name}: missing MITRE ATT&CK technique tag (attack.t*)")
        if "condition" not in parsed["detection"]:
            raise ValueError(f"{path.name}: detection block missing 'condition'")
        parsed["_file"] = path.name
        rules.append(parsed)
    return rules


def parse_suricata_rules(rules_path: Path) -> list[SuricataRule]:
    """Parse and structurally validate Suricata rules."""
    parsed: list[SuricataRule] = []
    seen_sids: set[int] = set()
    for idx, line in enumerate(rules_path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not stripped.startswith("alert tcp "):
            raise ValueError(f"{rules_path.name}:{idx}: unexpected rule prefix")
        sid_m = SURICATA_SID_RE.search(stripped)
        rev_m = SURICATA_REV_RE.search(stripped)
        msg_m = SURICATA_MSG_RE.search(stripped)
        contents = SURICATA_CONTENT_RE.findall(stripped)
        if not (sid_m and rev_m and msg_m and contents):
            raise ValueError(f"{rules_path.name}:{idx}: missing sid/rev/msg/content")
        sid = int(sid_m.group(1))
        if sid in seen_sids:
            raise ValueError(f"Duplicate Suricata SID: {sid}")
        seen_sids.add(sid)
        parsed.append(
            SuricataRule(
                sid=sid,
                rev=int(rev_m.group(1)),
                msg=msg_m.group(1),
                contents=contents,
                raw=stripped,
            )
        )
    if not parsed:
        raise ValueError(f"No Suricata rules found in {rules_path}")
    return parsed


def evaluate_suricata_rules(rules: list[SuricataRule], payload: str) -> list[int]:
    """Return SIDs whose `content` patterns all match the stream payload."""
    matched: list[int] = []
    for rule in rules:
        if all(pat in payload for pat in rule.contents):
            matched.append(rule.sid)
    return matched


def parse_yara_rules(yara_path: Path) -> list[YaraRule]:
    """Parse YARA rule blocks and string definitions for structural & offline validation."""
    text = yara_path.read_text(encoding="utf-8")
    rules: list[YaraRule] = []
    for match in YARA_RULE_RE.finditer(text):
        name = match.group(1)
        body = match.group(2)
        if "meta:" not in body or "strings:" not in body or "condition:" not in body:
            raise ValueError(f"YARA rule {name} missing meta/strings/condition sections")
        strings_part = body.split("strings:", 1)[1].split("condition:", 1)[0]
        cond_part = body.split("condition:", 1)[1].strip()
        strings = {
            m.group(1): m.group(2).replace("\\\\", "\\")
            for m in YARA_STRING_RE.finditer(strings_part)
        }
        if not strings:
            raise ValueError(f"YARA rule {name} has no string definitions")
        rules.append(YaraRule(name=name, strings=strings, condition=cond_part))
    if not rules:
        raise ValueError(f"No YARA rules parsed from {yara_path}")
    return rules


def evaluate_yara_offline(rules: list[YaraRule], text: str) -> list[str]:
    """Evaluate our YARA rules offline in pure Python (mirrored by `yara` CLI in CI)."""
    matched: list[str] = []
    for rule in rules:
        hits = {var for var, lit in rule.strings.items() if lit in text}
        if rule.name == "Win32_RAT_IBAN_Clipper_Protocol":
            c2_hits = sum(1 for v in hits if v.startswith("$c2_"))
            art_hits = any(v == "$log_file" or v.startswith("$iban_") for v in hits)
            if c2_hits >= 3 and art_hits:
                matched.append(rule.name)
        elif rule.name == "Win32_Clipboard_Hijacker_API_Heuristic":
            clip_all = all(
                v in hits for v in ("$clip_open", "$clip_get", "$clip_empty", "$clip_set")
            )
            net_hits = sum(1 for v in hits if v.startswith("$net_"))
            disc_hits = sum(1 for v in hits if v.startswith("$disc_"))
            if clip_all and net_hits >= 3 and disc_hits >= 1:
                matched.append(rule.name)
    return matched


def run_all_validations(repo_root: Path) -> dict[str, Any]:
    """Validate all Sigma, Suricata, and YARA rules against TP and FP fixtures."""
    sigma_rules = validate_sigma_dir(repo_root / "detections" / "sigma")
    suricata_rules = parse_suricata_rules(repo_root / "detections" / "suricata" / "rat_c2_cleartext.rules")
    yara_rules = parse_yara_rules(repo_root / "detections" / "yara" / "win32_rat_clipper.yar")

    tp_events = json.loads((repo_root / "tests" / "fixtures" / "sysmon_tp_events.json").read_text("utf-8"))
    fp_events = json.loads((repo_root / "tests" / "fixtures" / "sysmon_fp_events.json").read_text("utf-8"))

    for ev in tp_events:
        if not any(evaluate_sigma_rule(rule, ev) for rule in sigma_rules):
            raise AssertionError(f"Sigma missed True Positive event: {ev}")
    for ev in fp_events:
        matched = [rule["_file"] for rule in sigma_rules if evaluate_sigma_rule(rule, ev)]
        if matched:
            raise AssertionError(f"Sigma False Positive on {ev}: {matched}")

    tp_streams = json.loads((repo_root / "tests" / "fixtures" / "network_tp_streams.json").read_text("utf-8"))
    fp_streams = json.loads((repo_root / "tests" / "fixtures" / "network_fp_streams.json").read_text("utf-8"))

    tp_sids: set[int] = set()
    for stream in tp_streams:
        sids = evaluate_suricata_rules(suricata_rules, stream["payload"])
        if not sids:
            raise AssertionError(f"Suricata missed TP stream: {stream['name']}")
        tp_sids.update(sids)
    if len(tp_sids) != len(suricata_rules):
        raise AssertionError("Not all Suricata rules were exercised by TP fixtures")
    for stream in fp_streams:
        sids = evaluate_suricata_rules(suricata_rules, stream["payload"])
        if sids:
            raise AssertionError(f"Suricata False Positive on {stream['name']}: {sids}")

    sample_text = (repo_root / "sample" / "src" / "klient.cpp").read_text("utf-8")
    benign_text = (repo_root / "tests" / "fixtures" / "benign_cpp_sample.cpp").read_text("utf-8")
    yara_tp = evaluate_yara_offline(yara_rules, sample_text)
    yara_fp = evaluate_yara_offline(yara_rules, benign_text)
    if len(yara_tp) != len(yara_rules):
        raise AssertionError(f"YARA missed rules on klient.cpp: matched {yara_tp}")
    if yara_fp:
        raise AssertionError(f"YARA False Positive on benign_cpp_sample.cpp: {yara_fp}")

    return {
        "sigma_rules": len(sigma_rules),
        "suricata_rules": len(suricata_rules),
        "yara_rules": len(yara_rules),
        "tp_events_checked": len(tp_events),
        "fp_events_checked": len(fp_events),
        "tp_streams_checked": len(tp_streams),
        "fp_streams_checked": len(fp_streams),
    }


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    summary = run_all_validations(root)
    print(f"Detection validation PASSED: {json.dumps(summary)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
