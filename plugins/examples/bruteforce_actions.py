"""Example plugins: the post-join brute-force connector contracts.

Reference implementations of the six credential brute-force actions
(docs/bjorn-parity.md row 5) plus the exfil child (row 9). Together with
`examples.scan_actions` they cover every action the orchestrator engine
(`src/engine.rs`) dispatches after a join.

The logic is deliberately simple and deterministic — the demo oracle
mirrors `src/engine.rs::demo_oracle` — real M3 connectors (paramiko /
impacket / freeRDP class equivalents) replace the bodies without changing
the contract: catalog-declared `action_id`, `validate_params` via the SDK
mirror of the Rust gate, `run` returning the catalog's `returns` keys.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar

from wifikitty_sdk import Action, ActionSpec, port_condition_error

#: Demo network view (mirrors src/sim.rs demo_hosts); real connectors
#: probe the live network instead.
_DEMO_NETWORK: dict[str, list[int]] = {
    "10.0.0.20": [80, 443],
    "10.0.0.31": [21, 445],
    "10.0.0.52": [22, 23],
    "10.0.0.9": [23],
}

#: Demo crack oracle (mirrors src/engine.rs::demo_oracle): labbox SSH,
#: NAS FTP+SMB.
_DEMO_CRACKS: set[tuple[str, str]] = {
    ("10.0.0.52", "ssh"),
    ("10.0.0.31", "ftp"),
    ("10.0.0.31", "smb"),
}


class BruteForceMixin:
    """Shared body for the credential brute-force connector actions.

    A mixin, not an Action subclass: the host discovers Action subclasses,
    and an abstract base would surface as a broken registration. Concrete
    connectors combine this mixin with `wifikitty_sdk.Action`.
    """

    #: Service name for the demo oracle; subclasses set action_id + port.
    service: ClassVar[str] = ""
    port: ClassVar[int] = 0

    if TYPE_CHECKING:  # typing seam only — Action.spec wins at runtime
        def spec(self) -> ActionSpec: ...

    def run(self, params: dict[str, Any]) -> dict[str, Any]:  # noqa: D102
        host = str(params["host"])
        port = int(params["port"])
        # Fail-closed port condition, identical to the engine gate.
        verified = (
            [port] if port in _DEMO_NETWORK.get(host, []) else None
        )
        err = port_condition_error(self.spec(), verified)
        if err is not None:
            return {"cracked": False, "credential": None, "denied": err}
        cracked = (host, self.service) in _DEMO_CRACKS
        credential = f"{self.service}://{host}:admin:s3cret" if cracked else None
        return {"cracked": cracked, "credential": credential}


class BruteforceSsh(BruteForceMixin, Action):
    action_id: ClassVar[str] = "attack.bruteforce_ssh"
    service = "ssh"
    port = 22


class BruteforceFtp(BruteForceMixin, Action):
    action_id: ClassVar[str] = "attack.bruteforce_ftp"
    service = "ftp"
    port = 21


class BruteforceSmb(BruteForceMixin, Action):
    action_id: ClassVar[str] = "attack.bruteforce_smb"
    service = "smb"
    port = 445


class BruteforceTelnet(BruteForceMixin, Action):
    action_id: ClassVar[str] = "attack.bruteforce_telnet"
    service = "telnet"
    port = 23


class BruteforceRdp(BruteForceMixin, Action):
    action_id: ClassVar[str] = "attack.bruteforce_rdp"
    service = "rdp"
    port = 3389


class BruteforceSql(BruteForceMixin, Action):
    action_id: ClassVar[str] = "attack.bruteforce_sql"
    service = "sql"
    port = 1433


class ExfilFile(Action):
    """attack.exfil_file: copy a discovered file into the loot taxonomy."""

    action_id: ClassVar[str] = "attack.exfil_file"

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        host = str(params["host"])
        path = str(params["path"])
        max_bytes = int(params["max_bytes"])
        bytes_ = min(64, max_bytes)  # demo payload
        return {"loot_path": f"/loot/data_stolen/{path}@{host}", "bytes": bytes_}
