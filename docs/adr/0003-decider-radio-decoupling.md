# ADR-0003: Decider ≠ radio driver — plan files, isolation, watchdogs

- **Status:** Accepted (2026-12-30)
- **Date:** 2026-12-30
- **Evidence:** `references/kestrel` (`agent/controller.py`, `agent/spec.py`,
  `capture.py`), `references/cyd_loki` (dual-core task pinning,
  `loki_recon.cpp:1570`), `references/FlipperAgent` (UART side-channel,
  `flipperzero-mcp/firmware/tcp_uart_bridge/`), `references/Ragnar`
  (`_execute_with_timeout`, `orchestrator.py:171-210`), `references/Bjorn`
  (no-timeout stall failure mode).

## Context

Autonomy demands crash isolation: a hung radio driver, an OOM'd learning
process, or a wedged display must not take the device down.

- Kestrel is the strongest precedent: the learning agent **never touches the
  radio** — it writes `scan-override.json` and a separate capture-launcher
  process relaunches the capture tool pinned to that plan; heavy torch stack
  lives in its own process so OOM can't kill the plugin daemon; a watchdog
  benches stuck plugins.
- cyd_loki splits work across ESP32 cores (recon on Core 0, UI on Core 1) —
  the same isolation idea at RTOS scale.
- FlipperAgent gives WiFi attacks an **independent UART side-channel** so
  control and RF paths never block each other.
- Bjorn's failure mode: no action timeouts, serial execution, one hang stalls
  everything. Ragnar fixed it with `_execute_with_timeout` (watchdog thread
  per action).

## Decision

1. **The decider (policy/learning layer) never touches hardware.** It emits a
   versioned *plan* (next-channel schedule, dwell times, target list, lever
   selection) as an atomic file write / typed message.
2. **Isolated driver processes** execute plans: a `radio-driver` (capture +
   frame injection) and a `join-driver` (STA association, scanning, service
   probes, brute-force). Each is watchdogged; a stuck action is killed and
   retried with backoff (Ragnar timeout pattern).
3. **Spec-versioned env contract** (kestrel `agent/spec.py` model): the
   observation vector and action space are versioned; on `SPEC_VERSION`
   mismatch or model load failure, fall back to a **scripted baseline policy**
   so the device keeps hunting.
4. **Crash isolation:** engine, decider, and drivers are separate processes
   (or, on constrained targets, separate tasks/threads with no shared mutable
   globals — Bjorn's singleton is the anti-pattern).
5. **Plan-file latency is acceptable:** control loop periods are seconds;
   RF-critical paths (frame timing) live inside the driver.

## Consequences

- **Positive:** any component can crash/restart without losing the mission;
  the learning stack can grow (even to torch-class models on a Pi 5) without
  endangering the daemon; drivers are unit-testable against fake radios.
- **Negative:** more moving parts; IPC/plan-file protocol must be specified
  and versioned (it becomes ADR-0007's schema sibling); debugging spans
  processes (mitigated by the unified event bus + audit log).