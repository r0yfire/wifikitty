"""Tests for the plugin Action base class (param validation parity with Rust dispatch)."""

from __future__ import annotations

from typing import Any

import pytest
from wifikitty_sdk import Action, CatalogError


class BruteForceSSH(Action):
    """Dummy community action for tests — mirrors actions/attack.bruteforce_ssh.json."""

    action_id = "attack.bruteforce_ssh"


VALID: dict[str, Any] = {"host": "10.0.0.5", "port": 22, "wordlist": "small"}


def test_valid_params_pass() -> None:
    assert BruteForceSSH().validate_params(VALID) == []


def test_missing_required_param() -> None:
    params = dict(VALID)
    del params["host"]
    errors = BruteForceSSH().validate_params(params)
    assert any("missing required param: 'host'" in e for e in errors)


def test_wrong_type_rejected() -> None:
    errors = BruteForceSSH().validate_params({**VALID, "port": "22"})
    assert any("expected int" in e for e in errors)


def test_bool_not_int() -> None:
    # bool is an int subclass in Python; the gate must reject it explicitly.
    errors = BruteForceSSH().validate_params({**VALID, "port": True})
    assert any("expected int" in e for e in errors)


def test_enum_violation() -> None:
    errors = BruteForceSSH().validate_params({**VALID, "wordlist": "gigantic"})
    assert any("not in enum" in e for e in errors)


def test_undeclared_param_smuggling_guard() -> None:
    errors = BruteForceSSH().validate_params({**VALID, "extra": "oops"})
    assert any("undeclared param" in e for e in errors)


def test_control_chars_rejected() -> None:
    errors = BruteForceSSH().validate_params({**VALID, "host": "10.0.0.5\nrm -rf /"})
    assert any("control characters" in e for e in errors)


def test_range_enforced() -> None:
    errors = BruteForceSSH().validate_params({**VALID, "port": 99999})
    assert any("> max" in e for e in errors)
    errors = BruteForceSSH().validate_params({**VALID, "port": 0})
    assert any("< min" in e for e in errors)


def test_unknown_action_id_raises() -> None:
    class Ghost(Action):
        action_id = "ghost.action"

    with pytest.raises(CatalogError, match="unknown action"):
        Ghost().validate_params({})


def test_undeclared_action_id_raises() -> None:
    class NoId(Action):
        action_id = ""

    with pytest.raises(CatalogError, match="action_id not declared"):
        NoId().spec()


def test_base_run_not_implemented() -> None:
    with pytest.raises(NotImplementedError):
        BruteForceSSH().run(VALID)
