"""Brute-force connector example-plugin tests (docs/bjorn-parity.md row 5/9)."""

from __future__ import annotations

import examples.bruteforce_actions as bf
from wifikitty_host import register_plugin_module
from wifikitty_sdk import get_action_spec


def test_all_six_connectors_register_clean() -> None:
    registrations = register_plugin_module(bf)
    assert len(registrations) == 7  # six connectors + exfil
    assert all(r.ok for r in registrations), [r.errors for r in registrations]
    ids = {r.action_id for r in registrations}
    assert ids == {
        "attack.bruteforce_ssh",
        "attack.bruteforce_ftp",
        "attack.bruteforce_smb",
        "attack.bruteforce_telnet",
        "attack.bruteforce_rdp",
        "attack.bruteforce_sql",
        "attack.exfil_file",
    }


def test_connector_results_follow_demo_oracle() -> None:
    ssh = bf.BruteforceSsh()
    out = ssh.run({"host": "10.0.0.52", "port": 22, "wordlist": "small"})
    assert out["cracked"] is True
    assert out["credential"].startswith("ssh://10.0.0.52:")
    # Printer has no 22: fail-closed denial, not a crack attempt.
    out = ssh.run({"host": "10.0.0.20", "port": 22, "wordlist": "small"})
    assert out["cracked"] is False and "denied" in out
    # Unverified port state on an unknown host: fail closed too.
    out = ssh.run({"host": "10.9.9.9", "port": 22, "wordlist": "small"})
    assert out["cracked"] is False and "fail-closed" in out["denied"]


def test_connector_params_match_catalog() -> None:
    for cls in (bf.BruteforceSsh, bf.BruteforceFtp, bf.BruteforceSmb, bf.BruteforceTelnet):
        spec = get_action_spec(cls.action_id)
        assert cls.port in spec.ports
        errors = cls().validate_params(
            {"host": "10.0.0.52", "port": cls.port, "wordlist": "small"}
        )
        assert errors == [], f"{cls.action_id}: {errors}"
        # Undeclared param is rejected (smuggling guard).
        assert cls().validate_params(
            {"host": "h", "port": cls.port, "wordlist": "small", "evil": 1}
        )


def test_exfil_returns_catalog_keys() -> None:
    exfil = bf.ExfilFile()
    out = exfil.run({"host": "10.0.0.31", "path": "data/db.bak", "max_bytes": 1024})
    assert set(out) == set(exfil.spec().returns)
    assert out["loot_path"].endswith("data/db.bak@10.0.0.31")
    assert out["bytes"] <= 1024
