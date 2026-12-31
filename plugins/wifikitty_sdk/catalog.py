"""Typed loader for the generated action catalog (ADR-0007).

Loads `_generated_catalog.json` (committed, codegen-produced) and exposes
immutable specs. Malformed or inconsistent catalogs raise `CatalogError`
loudly at load time — never silently at dispatch time.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_CATALOG_PATH = Path(__file__).resolve().parent / "_generated_catalog.json"

_RISK_TIERS = frozenset({"low", "medium", "high"})


class CatalogError(Exception):
    """The generated catalog is missing, malformed, or inconsistent."""


@dataclass(frozen=True)
class ParamSpec:
    name: str
    type: str
    required: bool
    min: float | None
    max: float | None
    enum_values: tuple[str, ...]
    description: str


@dataclass(frozen=True)
class ActionSpec:
    id: str
    version: str
    description: str
    params: tuple[ParamSpec, ...]
    returns: tuple[str, ...]
    risk_tier: str
    arm_required: str | None
    scope_class: str
    parent: str | None
    #: Any-of parent list: satisfied when ANY listed parent succeeded for
    #: the target (Bjorn pattern: exfil gated by any credential crack).
    parents: tuple[str, ...]
    #: Port-condition gating (Bjorn port-match): empty = no condition;
    #: dispatch fails closed when the target's port state is unverified.
    ports: tuple[int, ...]
    timeout_s: int


def _parse_param(raw: Any, source: str) -> ParamSpec:
    if not isinstance(raw, dict):
        raise CatalogError(f"{source}: param entry must be an object")
    for key in ("name", "type"):
        if key not in raw:
            raise CatalogError(f"{source}: param missing '{key}'")
    return ParamSpec(
        name=str(raw["name"]),
        type=str(raw["type"]),
        required=bool(raw.get("required", False)),
        min=raw.get("min"),
        max=raw.get("max"),
        enum_values=tuple(raw.get("enum_values") or ()),
        description=str(raw.get("description", "")),
    )


def _parse_action(raw: Any) -> ActionSpec:
    if not isinstance(raw, dict):
        raise CatalogError("action entry must be an object")
    for key in ("id", "version", "risk_tier"):
        if key not in raw:
            raise CatalogError(f"action missing required key '{key}'")
    risk = str(raw["risk_tier"])
    if risk not in _RISK_TIERS:
        raise CatalogError(f"action '{raw['id']}': unknown risk_tier '{risk}'")
    # Risk-tier enforcement (ADR-0002, m5 audit): mirrors the Rust
    # validator + codegen — a high-risk action must declare its arm.
    if risk == "high" and not raw.get("arm_required"):
        raise CatalogError(
            f"action '{raw['id']}': high-risk action must declare arm_required "
            "(default-off capability arming)"
        )
    return ActionSpec(
        id=str(raw["id"]),
        version=str(raw["version"]),
        description=str(raw.get("description", "")),
        params=tuple(_parse_param(p, str(raw.get("id", "?"))) for p in raw.get("params", [])),
        returns=tuple(str(r) for r in raw.get("returns", [])),
        risk_tier=risk,
        arm_required=raw.get("arm_required"),
        scope_class=str(raw.get("scope_class", "")),
        parent=raw.get("parent"),
        parents=tuple(str(p) for p in raw.get("parents") or ()),
        ports=tuple(int(p) for p in raw.get("ports") or ()),
        timeout_s=int(raw.get("timeout_s", 30)),
    )


def load_catalog(path: Path | None = None) -> dict[str, ActionSpec]:
    """Parse + cross-validate the generated catalog; returns id -> spec."""
    catalog_path = path or _CATALOG_PATH
    try:
        raw = json.loads(catalog_path.read_text(encoding="utf-8"))
    except FileNotFoundError as err:
        raise CatalogError(
            f"generated catalog missing: {catalog_path} — run tools/codegen.py"
        ) from err
    except json.JSONDecodeError as err:
        raise CatalogError(f"generated catalog unparseable: {err}") from err
    if not isinstance(raw, dict) or "actions" not in raw:
        raise CatalogError("generated catalog: missing 'actions'")
    specs: dict[str, ActionSpec] = {}
    for entry in raw["actions"]:
        spec = _parse_action(entry)
        if spec.id in specs:
            raise CatalogError(f"duplicate action id '{spec.id}'")
        specs[spec.id] = spec
    for spec in specs.values():
        if spec.parent is not None and spec.parent not in specs:
            raise CatalogError(f"action '{spec.id}' references unknown parent '{spec.parent}'")
        for p in spec.parents:
            if p not in specs:
                raise CatalogError(f"action '{spec.id}' references unknown parent '{p}'")
    return specs


def get_action_spec(action_id: str, catalog: dict[str, ActionSpec] | None = None) -> ActionSpec:
    """Look up one action spec; raises CatalogError for unknown ids."""
    specs = catalog if catalog is not None else load_catalog()
    try:
        return specs[action_id]
    except KeyError:
        raise CatalogError(f"unknown action: '{action_id}'") from None
