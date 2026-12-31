#!/usr/bin/env python3
"""wifikitty action-catalog codegen (ADR-0007, M0).

Reads hand-authored action definitions from ``actions/*.json`` (schema in
``actions/schema.json``), validates them with a structural subset of the
schema (stdlib-only — no jsonschema dependency), and emits the generated
artifacts consumed by both languages:

  * ``assets/actions.generated.json``            — Rust core (include_str!)
  * ``plugins/wifikitty_sdk/_generated_catalog.json`` — Python plugin SDK
  * ``docs/actions.md``                          — generated action docs

Deterministic output (sorted, fixed key order, no timestamps) so CI can
enforce freshness with ``git diff --exit-code``.

Usage: python3 tools/codegen.py [--check]
  --check  validate + compare against committed artifacts (exit 1 if stale)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, NoReturn

REPO_ROOT = Path(__file__).resolve().parent.parent
ACTIONS_DIR = REPO_ROOT / "actions"
RUST_OUT = REPO_ROOT / "assets" / "actions.generated.json"
PY_OUT = REPO_ROOT / "plugins" / "wifikitty_sdk" / "_generated_catalog.json"
DOC_OUT = REPO_ROOT / "docs" / "actions.md"

SCHEMA_VERSION = "0"
ID_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
PARAM_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
PARAM_TYPES = {"string", "int", "float", "bool", "enum"}
RISK_TIERS = {"low", "medium", "high"}
ACTION_KEYS = {
    "id",
    "version",
    "description",
    "params",
    "returns",
    "risk_tier",
    "arm_required",
    "scope_class",
    "parent",
    "parents",
    "ports",
    "timeout_s",
}
PARAM_KEYS = {"name", "type", "required", "min", "max", "enum_values", "description"}


class CatalogError(Exception):
    pass


def fail(msg: str) -> NoReturn:
    raise CatalogError(msg)


def validate_action(raw: Any, source: str) -> dict[str, Any]:
    """Structural validation of one action definition; returns normalized."""
    if not isinstance(raw, dict):
        fail(f"{source}: action definition must be a JSON object")
    unknown = set(raw) - ACTION_KEYS
    if unknown:
        fail(f"{source}: unknown keys {sorted(unknown)}")
    for key in ("id", "version", "description", "risk_tier"):
        if key not in raw:
            fail(f"{source}: missing required key '{key}'")
    action_id = raw["id"]
    if not isinstance(action_id, str) or not ID_RE.match(action_id):
        fail(f"{source}: invalid id {action_id!r}")
    version = raw["version"]
    if not isinstance(version, str) or not VERSION_RE.match(version):
        fail(f"{source}: version must be semver (x.y.z), got {version!r}")
    if not isinstance(raw["description"], str) or not raw["description"]:
        fail(f"{source}: description must be a non-empty string")
    if raw["risk_tier"] not in RISK_TIERS:
        fail(f"{source}: risk_tier must be one of {sorted(RISK_TIERS)}")

    params_raw = raw.get("params", [])
    if not isinstance(params_raw, list):
        fail(f"{source}: params must be a list")
    params: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for p in params_raw:
        if not isinstance(p, dict):
            fail(f"{source}: param entry must be an object")
        p_unknown = set(p) - PARAM_KEYS
        if p_unknown:
            fail(f"{source}: param unknown keys {sorted(p_unknown)}")
        for key in ("name", "type"):
            if key not in p:
                fail(f"{source}: param missing '{key}'")
        name = p["name"]
        if not isinstance(name, str) or not PARAM_NAME_RE.match(name):
            fail(f"{source}: param name {name!r} invalid")
        if name in seen_names:
            fail(f"{source}: duplicate param '{name}'")
        seen_names.add(name)
        ptype = p["type"]
        if ptype not in PARAM_TYPES:
            fail(f"{source}: param '{name}' type {ptype!r} invalid")
        normalized: dict[str, Any] = {
            "name": name,
            "type": ptype,
            "required": bool(p.get("required", False)),
            "min": p.get("min"),
            "max": p.get("max"),
            "enum_values": list(p.get("enum_values", [])),
            "description": p.get("description", ""),
        }
        if ptype == "enum" and not normalized["enum_values"]:
            fail(f"{source}: enum param '{name}' needs enum_values")
        lo, hi = normalized["min"], normalized["max"]
        if lo is not None and hi is not None and lo > hi:
            fail(f"{source}: param '{name}' min > max")
        params.append(normalized)

    returns = raw.get("returns", [])
    if not isinstance(returns, list) or not all(isinstance(r, str) for r in returns):
        fail(f"{source}: returns must be a list of strings")

    timeout = raw.get("timeout_s", 30)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not (1 <= timeout <= 3600):
        fail(f"{source}: timeout_s must be an int in 1..=3600")

    for key in ("arm_required", "scope_class", "parent"):
        value = raw.get(key)
        if value is not None and not isinstance(value, str):
            fail(f"{source}: {key} must be a string or null")

    # Risk-tier enforcement (ADR-0002, m5 audit): a high-risk action must
    # declare its capability arm — default-off arming is the buttonless
    # device's safety contract (the Rust validator and the SDK loader
    # enforce the same rule at their own layers).
    if raw["risk_tier"] == "high" and not raw.get("arm_required"):
        fail(
            f"{source}: high-risk action {action_id} must declare arm_required "
            "(default-off capability arming)"
        )

    parents_raw = raw.get("parents", [])
    if not isinstance(parents_raw, list) or not all(isinstance(p, str) for p in parents_raw):
        fail(f"{source}: parents must be a list of strings")
    parents = list(parents_raw)

    ports_raw = raw.get("ports", [])
    if not isinstance(ports_raw, list) or not all(
        isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535
        for p in ports_raw
    ):
        fail(f"{source}: ports must be a list of ints in 1..=65535")
    ports = list(ports_raw)
    if len(set(ports)) != len(ports):
        fail(f"{source}: duplicate entries in ports")

    return {
        "id": action_id,
        "version": version,
        "description": raw["description"],
        "params": params,
        "returns": returns,
        "risk_tier": raw["risk_tier"],
        "arm_required": raw.get("arm_required"),
        "scope_class": raw.get("scope_class", ""),
        "parent": raw.get("parent"),
        "parents": parents,
        "ports": ports,
        "timeout_s": timeout,
    }


def build_catalog() -> dict[str, Any]:
    files = sorted(ACTIONS_DIR.glob("*.json"))
    if not files:
        raise CatalogError(f"no action definitions found in {ACTIONS_DIR}")
    actions: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    for path in files:
        if path.name == "schema.json":
            continue
        raw = json.loads(path.read_text(encoding="utf-8"))
        spec = validate_action(raw, path.name)
        if spec["id"] in by_id:
            raise CatalogError(f"duplicate action id '{spec['id']}' ({by_id[spec['id']]} vs {path.name})")
        by_id[spec["id"]] = spec
        actions.append(spec)
    # Parent references must resolve (cross-file check).
    for spec in actions:
        parent = spec["parent"]
        if parent is not None and parent not in by_id:
            raise CatalogError(f"action '{spec['id']}' references unknown parent '{parent}'")
        for p in spec["parents"]:
            if p not in by_id:
                raise CatalogError(f"action '{spec['id']}' references unknown parent '{p}'")
    actions.sort(key=lambda s: s["id"])
    return {"schema_version": SCHEMA_VERSION, "actions": actions}


def render_json(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def render_docs(catalog: dict[str, Any]) -> str:
    lines = [
        "<!-- GENERATED by tools/codegen.py — do not edit. -->",
        "",
        "# Action catalog",
        "",
        f"Schema version **{catalog['schema_version']}** — "
        f"{len(catalog['actions'])} actions. Single source of truth: "
        "`actions/*.json`; consumed by the Rust core and the Python plugin "
        "SDK (ADR-0007). Risk tiers and arms per ADR-0002.",
        "",
        "| Action | Version | Risk | Arm | Parent | Ports | Timeout | Params |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for spec in catalog["actions"]:
        params = ", ".join(
            p["name"] + ("*" if p["required"] else "") for p in spec["params"]
        ) or "—"
        ports = ", ".join(str(p) for p in spec.get("ports", [])) or "—"
        lines.append(
            f"| `{spec['id']}` | {spec['version']} | {spec['risk_tier']} "
            f"| {spec['arm_required'] or '—'} | {spec['parent'] or '—'} "
            f"| {ports} | {spec['timeout_s']}s | {params} |"
        )
    lines.append("")
    for spec in catalog["actions"]:
        lines.append(f"- **`{spec['id']}`** — {spec['description']}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate and verify committed artifacts are fresh (CI mode)",
    )
    args = parser.parse_args()

    try:
        catalog = build_catalog()
    except CatalogError as err:
        print(f"codegen: catalog invalid: {err}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as err:
        print(f"codegen: JSON parse error: {err}", file=sys.stderr)
        return 1

    rendered = render_json(catalog)
    docs = render_docs(catalog)
    targets = [RUST_OUT, PY_OUT]
    if args.check:
        stale = False
        for path in targets:
            if not path.exists() or path.read_text(encoding="utf-8") != rendered:
                print(f"codegen: STALE {path.relative_to(REPO_ROOT)}", file=sys.stderr)
                stale = True
        if DOC_OUT.exists() and DOC_OUT.read_text(encoding="utf-8") != docs:
            print(f"codegen: STALE {DOC_OUT.relative_to(REPO_ROOT)}", file=sys.stderr)
            stale = True
        return 1 if stale else 0

    for path in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered, encoding="utf-8")
    DOC_OUT.parent.mkdir(parents=True, exist_ok=True)
    DOC_OUT.write_text(docs, encoding="utf-8")
    print(
        f"codegen: {len(catalog['actions'])} actions -> "
        + ", ".join(str(p.relative_to(REPO_ROOT)) for p in [*targets, DOC_OUT])
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
