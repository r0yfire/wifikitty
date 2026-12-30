"""Tests for the plugin host registration/validation skeleton (ADR-0009)."""

from __future__ import annotations

import types
from typing import Any

from wifikitty_host import SUPPORTED_HOOK_API_VERSION, discover_plugin_actions
from wifikitty_sdk import Action, load_catalog


def _module_with(*classes: type[Action]) -> types.ModuleType:
    mod = types.ModuleType("fake_plugin")
    for cls in classes:
        setattr(mod, cls.__name__, cls)
    return mod


class Good(Action):
    action_id = "attack.identify_services"


class UnknownAction(Action):
    action_id = "ghost.action"


class WrongHookVersion(Action):
    action_id = "attack.identify_services"
    hook_api_version = SUPPORTED_HOOK_API_VERSION + 1


class NoId(Action):
    action_id = ""


CATALOG = load_catalog()


def test_good_plugin_registers() -> None:
    regs = discover_plugin_actions(_module_with(Good), CATALOG)
    assert len(regs) == 1
    assert regs[0].ok
    assert regs[0].action_id == "attack.identify_services"


def test_unknown_action_id_reported_not_raised() -> None:
    regs = discover_plugin_actions(_module_with(UnknownAction), CATALOG)
    assert not regs[0].ok
    assert any("unknown action" in e for e in regs[0].errors)


def test_wrong_hook_version_reported() -> None:
    regs = discover_plugin_actions(_module_with(WrongHookVersion), CATALOG)
    assert not regs[0].ok
    assert any("hook_api_version" in e for e in regs[0].errors)


def test_missing_action_id_reported() -> None:
    regs = discover_plugin_actions(_module_with(NoId), CATALOG)
    assert not regs[0].ok
    assert any("action_id not declared" in e for e in regs[0].errors)


def test_multiple_plugins_isolated() -> None:
    regs = discover_plugin_actions(_module_with(Good, UnknownAction, Good.__mro__[0]), CATALOG)
    # Base Action itself must not be discovered; two real classes appear.
    assert len(regs) == 2
    assert sum(1 for r in regs if r.ok) == 1


def test_registration_actions_validate_params() -> None:
    regs = discover_plugin_actions(_module_with(Good), CATALOG)
    action: Any = regs[0].action
    assert action is not None
    assert action.validate_params({"host": "10.0.0.5"}) == []
    assert action.validate_params({}) != []