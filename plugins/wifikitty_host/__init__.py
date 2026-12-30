"""wifikitty Python plugin host skeleton (ADR-0009 plugin isolation).

Plugins run in a separate CPython host process; the Rust core embeds no
interpreter, so a crashing plugin cannot take down the engine. M0 ships the
registration/validation half of that contract; the process/IPC half (typed
event bus + plan files, ADR-0003) lands with M1.
"""

from .host import (
    SUPPORTED_HOOK_API_VERSION,
    PluginRegistration,
    discover_plugin_actions,
    register_plugin_module,
)

__all__ = [
    "SUPPORTED_HOOK_API_VERSION",
    "PluginRegistration",
    "discover_plugin_actions",
    "register_plugin_module",
]