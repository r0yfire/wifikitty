"""Tests for the generated-catalog loader (SDK side of the ADR-0007 contract)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from wifikitty_sdk import CatalogError, get_action_spec, load_catalog


def test_generated_catalog_loads() -> None:
    catalog = load_catalog()
    assert catalog, "generated catalog must not be empty"
    # M0 demo catalog contents (see actions/*.json).
    expected = {
        "attack.bruteforce_ssh",
        "attack.exfil_file",
        "attack.identify_services",
        "capture.deauth_csa",
        "capture.pmkid_quiet_assoc",
    }
    assert expected <= set(catalog)
    # Parity-hunt additions (docs/bjorn-parity.md §3).
    parity = {
        "network.discover_hosts",
        "attack.vuln_scan",
        "attack.bruteforce_ftp",
        "attack.bruteforce_smb",
        "attack.bruteforce_telnet",
    }
    assert parity <= set(catalog)


def test_port_conditions_exposed() -> None:
    """Port-condition gating flows through the generated catalog (ADR-0007)."""
    expected_ports = {
        "attack.bruteforce_ssh": (22,),
        "attack.bruteforce_ftp": (21,),
        "attack.bruteforce_smb": (445,),
        "attack.bruteforce_telnet": (23,),
    }
    for action_id, ports in expected_ports.items():
        spec = get_action_spec(action_id)
        assert spec.ports == ports, f"{action_id} port condition mismatch"
    # Actions without a port condition expose an empty tuple.
    assert get_action_spec("attack.identify_services").ports == ()


def test_bruteforce_spec_fields() -> None:
    spec = get_action_spec("attack.bruteforce_ssh")
    assert spec.version
    assert spec.risk_tier == "high"
    assert spec.arm_required == "join_attack"
    assert spec.parent == "attack.identify_services"
    assert 1 <= spec.timeout_s <= 3600
    names = {p.name for p in spec.params}
    assert names == {"host", "port", "wordlist"}
    wordlist = next(p for p in spec.params if p.name == "wordlist")
    assert wordlist.type == "enum"
    assert set(wordlist.enum_values) == {"small", "medium"}


def test_unknown_action_raises() -> None:
    with pytest.raises(CatalogError, match="unknown action"):
        get_action_spec("nope.does_not_exist")


def _write_catalog(tmp_path: Path, actions: list[Any]) -> Path:
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps({"schema_version": "0", "actions": actions}), encoding="utf-8")
    return path


def test_missing_catalog_file_raises(tmp_path: Path) -> None:
    with pytest.raises(CatalogError, match="missing"):
        load_catalog(tmp_path / "nope.json")


def test_duplicate_id_rejected(tmp_path: Path) -> None:
    action = {"id": "a.b", "version": "0.1.0", "risk_tier": "low"}
    path = _write_catalog(tmp_path, [action, dict(action)])
    with pytest.raises(CatalogError, match="duplicate"):
        load_catalog(path)


def test_unknown_parent_rejected(tmp_path: Path) -> None:
    action = {"id": "a.b", "version": "0.1.0", "risk_tier": "low", "parent": "ghost"}
    path = _write_catalog(tmp_path, [action])
    with pytest.raises(CatalogError, match="unknown parent"):
        load_catalog(path)


def test_bad_risk_tier_rejected(tmp_path: Path) -> None:
    action = {"id": "a.b", "version": "0.1.0", "risk_tier": "critical"}
    path = _write_catalog(tmp_path, [action])
    with pytest.raises(CatalogError, match="risk_tier"):
        load_catalog(path)
