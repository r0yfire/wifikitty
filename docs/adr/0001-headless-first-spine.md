# ADR-0001: Headless-first engine spine

- **Status:** Accepted (2026-12-30)
- **Date:** 2026-12-30
- **Deciders:** wifikitty maintainer(s)
- **Evidence:** `references/wifi-sapper` (ADR-0001/0021/0045, `src/hunt_loop.cpp`,
  `src/core/event_bus.h`), `references/Ragnar` (`headlessRagnar.py:18-24`),
  `references/Bjorn` (`orchestrator.py` global-singleton race), survey reports
  in `docs/research/`.

## Context

wifikitty is buttonless and must run for days unattended. Reference repos show
two failure modes when display/input logic is coupled to the engine:

- Bjorn coordinates display, web, and orchestrator threads through a global
  mutable `SharedData` singleton; the display and orchestrator race on it, and
  one hung action stalls everything (no timeouts, no crash isolation).
- wifi-sapper solves this by making the engine a pure state machine and the
  surface-event bus (ADR-0021) so "screen/LED/serial/webhook are observers,
  never control flow"; a dead display must not stop the hunt.
- Ragnar's `headlessRagnar.py` shows the guard-before-import pattern: display
  init (which drives SPI/GPIO) is skipped entirely in headless mode.

## Decision

1. The core engine **never imports** display, input, or web code. It runs
   fully with zero surfaces attached.
2. All surfaces (e-ink renderer, web UI, webhook notifier, serial console)
   subscribe to a **typed event bus**; they may send *commands* (e.g.
   "pause", "re-render") through a validated command channel, never mutate
   engine state directly.
3. The e-ink renderer is a **pluggable service** with a driver-normalization
   layer (one import path per panel model, normalized partial/full update API
   — Bjorn's `epd_helper.py` pattern).
4. Hardware init (SPI/GPIO for the panel) is **conditional and late**; a
   headless guard exists before any display import.

## Consequences

- **Positive:** the whole hunt/crack/pet loop is host-testable (no hardware in
  CI); display failures, panel swaps, and web UI bugs cannot stop autonomy;
  clean seam for a future no-display (keychain) variant.
- **Negative:** event-bus indirection costs some performance and requires
  discipline; contributors must resist "just read the global" shortcuts
  (enforced in review + lint rules against cross-layer imports).
- **Neutral:** surfaces become optional dependencies; the shipped binary
  supports all of them (wifi-sapper ADR-0047 vocabulary rule).