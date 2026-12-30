# Architecture Decision Records — wifikitty

ADRs capture significant design decisions with context, evidence, and
consequences. Format inspired by wifi-sapper's `adr/` culture
(`adr/INDEX.md`, `docs/quality-bar.md`) and standard MADR style.

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-headless-first-spine.md) | Headless-first engine spine | Accepted (2026-12-30) |
| [0002](0002-safety-from-configuration.md) | Safety from configuration: arms, risk tiers, single dispatch path | Accepted (2026-12-30) |
| [0003](0003-decider-radio-decoupling.md) | Decider ≠ radio driver: plan files, isolation, watchdogs | Accepted (2026-12-30) |
| [0004](0004-cracked-results-as-reward.md) | Cracked results are the reward signal | Accepted (2026-12-30) |
| [0005](0005-tiered-ai-llm-never-decides.md) | Tiered AI; the LLM never decides | Accepted (2026-12-30) |
| [0006](0006-wpa3-era-capture.md) | WPA3-era capture: PMF-aware levers | Accepted (2026-12-30) |
| [0007](0007-generated-action-catalog.md) | Generated action catalog (single source of truth) | Accepted (2026-12-30) |
| [0008](0008-license-strategy.md) | License strategy: MIT core, clean-room discipline | Accepted (2026-12-30) |
| [0009](0009-target-hardware-and-language.md) | Target hardware & core language (v1) | Accepted (Pi Zero W; Rust core + Python plugins — 2026-12-30) |

**Status legend:** Proposed → Accepted → Superseded by [NNNN](...).