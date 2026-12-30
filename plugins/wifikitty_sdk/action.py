"""Plugin action base class (ADR-0007).

Subclasses declare an `action_id` from the generated catalog and implement
`run`. `validate_params` mirrors the Rust dispatch gate
(`src/dispatch.rs`) so plugin authors get identical errors at development
time — schema, types, ranges, enums, control-char rejection, and
undeclared-param smuggling guards.
"""

from __future__ import annotations

import math
from typing import Any, ClassVar

from .catalog import ActionSpec, CatalogError, ParamSpec, get_action_spec


def _has_control_chars(value: str) -> bool:
    """True if any char is a C0/C1 control character (mirrors Rust `char::is_control`)."""
    return any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in value)


def _check_value(param: ParamSpec, value: Any) -> list[str]:
    """Type/range/enum checks for one param value; returns error strings."""
    errors: list[str] = []
    name = param.name
    if param.type == "string":
        if not isinstance(value, str):
            return [f"param '{name}': expected string, got {type(value).__name__}"]
        if _has_control_chars(value):
            errors.append(f"param '{name}': string contains control characters")
    elif param.type == "int":
        # bool is a subclass of int in Python — reject explicitly.
        if isinstance(value, bool) or not isinstance(value, int):
            return [f"param '{name}': expected int, got {type(value).__name__}"]
        errors.extend(_check_range(param, float(value)))
    elif param.type == "float":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return [f"param '{name}': expected number, got {type(value).__name__}"]
        if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
            return [f"param '{name}': number must be finite"]
        errors.extend(_check_range(param, float(value)))
    elif param.type == "bool":
        if not isinstance(value, bool):
            return [f"param '{name}': expected bool, got {type(value).__name__}"]
    elif param.type == "enum":
        if not isinstance(value, str):
            return [f"param '{name}': expected string, got {type(value).__name__}"]
        if value not in param.enum_values:
            errors.append(
                f"param '{name}': value '{value}' not in enum {list(param.enum_values)}"
            )
    else:
        errors.append(f"param '{name}': unknown type '{param.type}' in catalog")
    return errors


def _check_range(param: ParamSpec, value: float) -> list[str]:
    errors: list[str] = []
    if param.min is not None and value < param.min:
        errors.append(f"param '{param.name}': {value} < min {param.min}")
    if param.max is not None and value > param.max:
        errors.append(f"param '{param.name}': {value} > max {param.max}")
    return errors


class Action:
    """Base class for community plugin actions.

    Contract (ADR-0007): the generated catalog is the single source of
    truth. `hook_api_version` must match the engine's supported version or
    the engine disables the action with a log line instead of crashing.
    """

    action_id: ClassVar[str] = ""
    hook_api_version: ClassVar[int] = 1

    def __init__(self, catalog: dict[str, ActionSpec] | None = None) -> None:
        self._catalog = catalog

    def spec(self) -> ActionSpec:
        """The generated spec for this action; CatalogError if unknown."""
        if not self.action_id:
            raise CatalogError("action_id not declared on subclass")
        return get_action_spec(self.action_id, self._catalog)

    def validate_params(self, params: dict[str, Any]) -> list[str]:
        """Validate a param dict against the catalog spec.

        Returns a list of error strings (empty = valid). Mirrors
        `src/dispatch.rs::validate_params`: undeclared params rejected,
        required-ness, JSON types, numeric ranges, enum membership, and
        control-character checks.
        """
        spec = self.spec()
        declared = {p.name for p in spec.params}
        errors: list[str] = []
        for key in sorted(params):
            if key not in declared:
                errors.append(f"undeclared param: '{key}' (smuggling guard)")
        for param in spec.params:
            if param.name not in params:
                if param.required:
                    errors.append(f"missing required param: '{param.name}'")
                continue
            errors.extend(_check_value(param, params[param.name]))
        return errors

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Execute the action. Subclasses must override."""
        raise NotImplementedError(
            f"action '{self.action_id}' must implement run()"
        )


def port_condition_error(
    spec: ActionSpec, open_ports: list[int] | None
) -> str | None:
    """Mirror of the Rust fail-closed port-condition gate (`src/dispatch.rs`).

    Returns None when the action may proceed on the given verified port
    state, else the denial reason a dispatch would produce. Plugin authors
    get the same feedback at development time as the engine gate.
    """
    if not spec.ports:
        return None
    if open_ports is None:
        return (
            f"action '{spec.id}' requires port condition {list(spec.ports)} "
            f"but target port state is unverified (fail-closed)"
        )
    if not any(p in open_ports for p in spec.ports):
        return (
            f"action '{spec.id}' port condition {list(spec.ports)} not met "
            f"on target (open: {open_ports})"
        )
    return None
