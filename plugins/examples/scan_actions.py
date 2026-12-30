"""Example plugins: the post-join scan contracts (docs/bjorn-parity.md).

Reference implementations of the discovery + identification action
contracts for plugin authors. The logic here is deliberately simple and
deterministic — real M3 drivers (ARP table, port scan) replace the bodies
without changing the contract: `action_id` from the generated catalog,
`validate_params` mirroring the Rust gate, and `run` returning the
catalog's declared `returns` keys.

Register with the host:

    from wifikitty_host import register_plugin_module
    import examples.scan_actions  # noqa: F401  (module-level Action subclasses)

    registrations = register_plugin_module(examples.scan_actions)
"""

from __future__ import annotations

from typing import Any, ClassVar

from wifikitty_sdk import Action

#: Demo network view (mirrors src/sim.rs demo_hosts); real drivers
#: discover hosts from the ARP table / ping sweep instead.
_DEMO_NETWORK: dict[str, list[int]] = {
    "10.0.0.20": [80, 443],
    "10.0.0.31": [21, 445],
    "10.0.0.52": [22, 23],
    "10.0.0.9": [23],
}

_SERVICE_NAMES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    80: "http",
    443: "https",
    445: "smb",
    1433: "mssql",
    3389: "rdp",
}


class DiscoverHosts(Action):
    """network.discover_hosts: sweep a CIDR and report the host inventory."""

    action_id: ClassVar[str] = "network.discover_hosts"

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        cidr = str(params["cidr"])
        cap = int(params.get("max_hosts", 64))
        prefix = cidr.split(".")[0] + "." + cidr.split(".")[1] + "." + cidr.split(".")[2]
        hosts = [ip for ip in _DEMO_NETWORK if ip.startswith(prefix + ".")]
        return {"hosts": hosts[:cap]}


class IdentifyServices(Action):
    """attack.identify_services: probe one host's open ports + services."""

    action_id: ClassVar[str] = "attack.identify_services"

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        host = str(params["host"])
        open_ports = _DEMO_NETWORK.get(host, [])
        services = [_SERVICE_NAMES.get(p, f"port/{p}") for p in open_ports]
        return {"open_ports": open_ports, "services": services}