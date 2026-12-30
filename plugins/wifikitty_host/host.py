"""Plugin discovery + registration validation (host side of the ADR-0009 contract).

A plugin module exposes ``wifikitty_sdk.Action`` subclasses. The host
discovers them, checks each against the generated catalog and the hook API
version, and reports per-plugin errors instead of crashing the host — the
isolation principle pwnagotchi demonstrates with its per-plugin queues
(``references/pwnagotchi/pwnagotchi/plugins/__init__.py``), enforced here by
process boundary (M1) + validation (M0).
"""

from __future__ import annotations

import types
from dataclasses import dataclass, field

from wifikitty_sdk import Action, ActionSpec, CatalogError, load_catalog

#: Bump when the host<->plugin contract changes incompatibly.
SUPPORTED_HOOK_API_VERSION = 1


@dataclass(frozen=True)
class PluginRegistration:
    """Outcome of registering one Action subclass (errors = do not load)."""

    action_id: str
    action: Action | None
    errors: tuple[str, ...] = field(default_factory=tuple)

    @property
    def ok(self) -> bool:
        return not self.errors and self.action is not None


def _iter_action_subclasses(module: types.ModuleType) -> list[type[Action]]:
    found: list[type[Action]] = []
    for value in vars(module).values():
        if (
            isinstance(value, type)
            and issubclass(value, Action)
            and value is not Action
        ):
            found.append(value)
    return found


def register_plugin_module(
    module: types.ModuleType, catalog: dict[str, ActionSpec] | None = None
) -> list[PluginRegistration]:
    """Validate every Action subclass in ``module`` against the catalog.

    Never raises for bad plugins: each subclass yields a
    ``PluginRegistration`` with either a usable ``action`` or explicit
    ``errors``. Catalog load failures DO raise (that is a broken build,
    not a broken plugin).
    """
    specs = catalog if catalog is not None else load_catalog()
    registrations: list[PluginRegistration] = []
    for cls in _iter_action_subclasses(module):
        action_id = getattr(cls, "action_id", "")
        hook_version = getattr(cls, "hook_api_version", 0)
        errors: list[str] = []
        if not action_id:
            errors.append("action_id not declared")
        if hook_version != SUPPORTED_HOOK_API_VERSION:
            errors.append(
                f"hook_api_version {hook_version} != supported "
                f"{SUPPORTED_HOOK_API_VERSION}"
            )
        action: Action | None = None
        if action_id and not errors:
            try:
                spec = cls(catalog=specs).spec()
            except CatalogError as err:
                errors.append(str(err))
            else:
                action = cls(catalog=specs)
                # Soft warning channel: unknown params surface at dispatch,
                # but we record them now for host logs.
                if not spec.description:
                    errors.append(f"action '{action_id}' has empty description")
        registrations.append(
            PluginRegistration(
                action_id=action_id or cls.__name__,
                action=action,
                errors=tuple(errors),
            )
        )
    return registrations


def discover_plugin_actions(
    module: types.ModuleType, catalog: dict[str, ActionSpec] | None = None
) -> list[PluginRegistration]:
    """Alias kept for readability at call sites."""
    return register_plugin_module(module, catalog)