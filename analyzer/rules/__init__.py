"""Loader aturan analyzer dari rules.yaml.

Bobot, severity, dan pemetaan ATT&CK disimpan di YAML agar parser tidak
menghardcode aturan (lihat AGENTS.md: Kontrak modul).

Loader ini sengaja tidak bergantung pada PyYAML; format yang didukung hanya
subset YAML sederhana yang dipakai rules.yaml proyek ini.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

RULES_PATH = Path(__file__).with_name("rules.yaml")


@dataclass(frozen=True, slots=True)
class RuleDef:
    """Definisi satu aturan dari rules.yaml."""

    rule_id: str
    title: str
    severity: str
    points: int
    attack: tuple[str, ...]
    recommendation: str


def _as_text(value: Any, default: str = "") -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return default
    return str(value)


def _parse_scalar(token: str) -> Any:
    value = token.strip()
    if not value:
        return ""
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    if value == "[]":
        return []
    if value.isdigit() or (value.startswith("-") and value[1:].isdigit()):
        return int(value)
    return value


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parser subset YAML untuk berkas aturan proyek (indentasi 2 spasi)."""

    root: dict[str, Any] = {}
    rules: dict[str, dict[str, Any]] = {}
    current_rule: dict[str, Any] | None = None
    current_list_key: str | None = None
    section: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if indent == 0:
            key, _, rest = stripped.partition(":")
            key = key.strip()
            rest = rest.strip()
            if key == "rules":
                section = "rules"
                root["rules"] = rules
            else:
                section = None
                root[key] = _parse_scalar(rest)
            continue

        if section != "rules":
            continue

        if indent == 2 and stripped.endswith(":"):
            rule_id = stripped[:-1].strip()
            current_rule = {}
            rules[rule_id] = current_rule
            current_list_key = None
            continue

        if current_rule is None:
            continue

        if indent == 4:
            key, _, rest = stripped.partition(":")
            key = key.strip()
            rest = rest.strip()
            if rest == "":
                current_rule[key] = []
                current_list_key = key
            else:
                current_rule[key] = _parse_scalar(rest)
                current_list_key = None
            continue

        if indent == 6 and stripped.startswith("- ") and current_list_key:
            item = _parse_scalar(stripped[2:])
            current = current_rule.get(current_list_key)
            if isinstance(current, list):
                current.append(item)

    return root


@lru_cache(maxsize=1)
def load_rule_defs(path: str | Path | None = None) -> dict[str, RuleDef]:
    """Muat dan validasi rules.yaml sekali per proses."""

    rules_path = Path(path) if path is not None else RULES_PATH
    data = _parse_simple_yaml(rules_path.read_text(encoding="utf-8"))
    raw_rules = data.get("rules")
    if not isinstance(raw_rules, dict):
        raise ValueError("rules.yaml harus berisi mapping 'rules'.")

    defs: dict[str, RuleDef] = {}
    for rule_id, raw in raw_rules.items():
        if not isinstance(rule_id, str) or not isinstance(raw, dict):
            raise ValueError(f"Definisi aturan tidak valid: {rule_id!r}")
        attack = raw.get("attack") or []
        if not isinstance(attack, list) or not all(
            isinstance(item, str) for item in attack
        ):
            raise ValueError(f"Field attack tidak valid untuk {rule_id!r}")
        defs[rule_id] = RuleDef(
            rule_id=rule_id,
            title=_as_text(raw.get("title"), rule_id),
            severity=_as_text(raw.get("severity"), "info"),
            points=int(raw.get("points", 0)),
            attack=tuple(attack),
            recommendation=_as_text(raw.get("recommendation")),
        )
    return defs


def rules_version(path: str | Path | None = None) -> str:
    """Versi rules untuk disimpan di Sample/Finding."""

    rules_path = Path(path) if path is not None else RULES_PATH
    data = _parse_simple_yaml(rules_path.read_text(encoding="utf-8"))
    version = data.get("version")
    if isinstance(version, str) and version.strip():
        return version.strip()
    return "unknown"
