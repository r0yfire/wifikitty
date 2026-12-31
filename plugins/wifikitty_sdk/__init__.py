"""wifikitty Python plugin SDK (ADR-0009: Python 3.11+ for packages/plugins).

Plugins run in an isolated CPython host process; the Rust engine core never
embeds an interpreter. The action contract is the generated catalog
(`_generated_catalog.json`, emitted by `tools/codegen.py` from
`actions/*.json`), so schema, gate, and SDK cannot drift (ADR-0007).
"""

from .action import Action, port_condition_error
from .catalog import ActionSpec, CatalogError, ParamSpec, get_action_spec, load_catalog

__version__ = "0.1.0-rc.1"

__all__ = [
    "Action",
    "ActionSpec",
    "CatalogError",
    "ParamSpec",
    "get_action_spec",
    "load_catalog",
    "port_condition_error",
    "__version__",
]
