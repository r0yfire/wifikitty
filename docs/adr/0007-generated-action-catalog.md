# ADR-0007: Generated action catalog (single source of truth)

- **Status:** Accepted (2026-12-30)
- **Date:** 2026-12-30
- **Evidence:** `references/triclops` (`registry.py` → `tools.json`: 238
     typed specs generated from each device's protocol definitions; one
     registry feeds model, dashboard, and MCP server), `references/FlipperAgent`
     (`core/registry.py` ModuleRegistry auto-discovery; risk map duplicated in
     TS and Python — drift risk noted in `safety-gate.ts`),
     `references/Bjorn` (`orchestrator.py:44-82` declarative JSON action
     registry with `b_class/b_module/b_port/b_parent`), `references/kestrel`
     (`plugins.py` capability/permission declarations, hook-API versioning).

## Context

wifikitty will have two action families (L2 capture levers and post-join
service attacks) plus maintenance actions (crack-sync, upload, pet care).
Every reference with a plugin/action system suffers from **schema drift**
when declarations are hand-maintained in parallel places:

- FlipperAgent duplicates its risk map in TypeScript and Python.
- Bjorn's convention-attribute registry works but is stringly-typed and
  unvalidated (a config typo with a trailing space fails silently).
- triclops solved it by *generating* the catalog from device protocol
  definitions, with typed params, `required`, `returns`, `transport`, and a
  `danger` bit — one registry feeding model, dashboard, and MCP.
- Kestrel adds hook-API versioning and capability/permission declarations so
  third-party plugins can't break the engine.

## Decision

1. **Actions are declared once**, in a typed schema (YAML/JSON + Python data
   classes): `id`, `version`, `params` (types, ranges, enums, required),
   `returns`, `risk_tier` (ADR-0002), `arm_required`, `scope_class`,
   `parent`/`child` gating (Bjorn pattern: bruteforce success → exfil child),
   `timeout_s` (Ragnar watchdog pattern), `retry_delay` semantics, and
   `hook_api` version (kestrel pattern).
2. **Codegen in CI** produces from the catalog: the dispatcher's validation
   table, the web UI's action list, `docs/actions.md`, and the pet's action
   vocabulary. No hand-written parallel lists anywhere.
3. **Auto-discovery** of implementation modules (FlipperAgent ModuleRegistry
   pattern): a module exporting the declared interface registers itself; CI
   fails if declaration and implementation disagree.
4. **Versioned hook API:** engine↔action contract carries a version;
   incompatible actions are disabled with a clear log line, not crashed.

## Consequences

- **Positive:** schema, gate, UI, and docs cannot drift; contributors add an
  action = declaration + implementation + fixture tests (low barrier, high
  consistency); the danger bit makes the safety model *structural*.
- **Negative:** codegen tooling to build and maintain; schema changes are
  breaking-change events requiring version bumps (accepted — that's the
  point).