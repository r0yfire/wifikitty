"""Example-plugin registration + SDK gate-mirror tests (ADR-0007 contract)."""

from __future__ import annotations

import examples.scan_actions as scan_actions
from wifikitty_host import register_plugin_module
from wifikitty_sdk import get_action_spec, port_condition_error


def test_example_plugins_register_clean() -> None:
    registrations = register_plugin_module(scan_actions)
    assert len(registrations) == 2
    by_id = {r.action_id: r for r in registrations}
    assert by_id["network.discover_hosts"].ok
    assert by_id["attack.identify_services"].ok
    assert all(not r.errors for r in registrations)


def test_example_plugin_runs_match_contract() -> None:
    discover = scan_actions.DiscoverHosts()
    out = discover.run({"cidr": "10.0.0.0/24", "max_hosts": 64})
    assert set(out) == set(discover.spec().returns)
    assert "10.0.0.52" in out["hosts"]

    identify = scan_actions.IdentifyServices()
    out = identify.run({"host": "10.0.0.52"})
    assert out["open_ports"] == [22, 23]
    assert out["services"] == ["ssh", "telnet"]


def test_example_plugin_rejects_smuggled_params() -> None:
    discover = scan_actions.DiscoverHosts()
    errors = discover.validate_params({"cidr": "10.0.0.0/24", "evil": "x"})
    assert any("undeclared" in e for e in errors)
    assert discover.validate_params({"cidr": "10.0.0.0/24"}) == []
    missing = scan_actions.IdentifyServices().validate_params({})
    assert any("missing required param" in e for e in missing)


def test_port_condition_mirror_matches_rust_gate() -> None:
    """SDK mirror of the fail-closed port gate (src/dispatch.rs step 4a)."""
    ssh = get_action_spec("attack.bruteforce_ssh")
    assert ssh.ports == (22,)
    # Unverified port state: fail closed.
    err = port_condition_error(ssh, None)
    assert err is not None and "fail-closed" in err
    # Verified ports without 22: denied.
    err = port_condition_error(ssh, [80, 443])
    assert err is not None and "not met" in err
    # Verified open 22: proceed.
    assert port_condition_error(ssh, [22, 80]) is None
    # Actions without a port condition always pass this gate.
    identify = get_action_spec("attack.identify_services")
    assert port_condition_error(identify, None) is None