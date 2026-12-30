# Architecture (skeleton — M0)

> Status: placeholder. The full design is specified in
> [`PROJECT_PLAN.md`](../PROJECT_PLAN.md) §§3–5 and the ADRs in
> [`adr/`](adr/INDEX.md); this page becomes the canonical system-design doc
> (P1–P8 made concrete) during M1–M2.

## What exists today (M0 skeleton)

| Module | Role | Contract |
| --- | --- | --- |
| `src/catalog.rs` | Typed action-catalog schema + validation | Consumes `assets/actions.generated.json` (codegen output, ADR-0007) |
| `src/dispatch.rs` | Single validated dispatch gate | schema → arm → parent → scope → rate limit → daily budget (ADR-0002) |
| `src/manifest.rs` | Per-target capture manifests | Deduped-by-BSSID JSONL state machine captured → submitted → cracked (ADR-0004) |
| `src/sim.rs` | Hardware-free simulation harness | Fake APs / levers / cracker; the M0 exit demo (`cargo run -- sim`) |
| `tools/codegen.py` | Action-catalog codegen | `actions/*.json` → Rust + Python artifacts + docs, deterministic |
| `plugins/wifikitty_sdk/` | Python plugin SDK | Loads the same generated catalog; param gate mirrors Rust dispatch |
| `plugins/wifikitty_host/` | Plugin host skeleton | Catalog-validated plugin registration; process isolation lands in M1 (ADR-0009) |

## Planned shape (from the ADRs)

- **Headless-first spine** (ADR-0001): engine loop with no display or input
  dependency; everything observable via logs/events.
- **Decider ≠ radio driver** (ADR-0003): plan files + typed event bus
  between decision logic and hardware drivers, with watchdogs.
- **Single-radio time-slicing** (ADR-0009): one brcmfmac interface
  time-shared between monitor phases (capture levers) and managed phases
  (join/attack/crack-sync), scheduled with pause-reasons and duty cycling.
- **Cracked-results-as-reward** (ADR-0004): manifest crack events feed the
  pet economy (XP/mood) and strategy learning — the novel closed loop.

See `docs/research/` for the evidence base (14 reference repos surveyed).