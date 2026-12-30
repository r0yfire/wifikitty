# ADR-0005: Tiered AI — the LLM never decides

- **Status:** Accepted (2026-12-30)
- **Date:** 2026-12-30
- **Evidence:** `references/Sablina-Tamagotchi-ESP32` (`main/agent_tools.h`:
     "the LLM writes the thought; `agent_decide_tool()` picks the action from
     hard state thresholds"; 3-tier personality ladder),
     `references/NeuroVulture` (`brain/agent.py` bandit, `genes/`,
     `personality/emotions.py` hysteresis), `references/pwnagotchi-zero`
     (`PwngBrain.java:124-173` Thompson Sampling), `references/kestrel`
     (`agent/policies.py` swappable algorithms + baseline fallback),
     `references/jayofelony/pwnagotchi` (A2C removed for stability). Survey
     cross-cutting table in `docs/research/survey-pets.md`.

## Context

Five "AI" tiers were observed across the references, with sharply different
fit for a buttonless battery device:

| Tier | Example | Fit |
|---|---|---|
| Rule/threshold orchestrator | Sablina `agent_decide_tool()` | Core. Deterministic, free, testable. |
| Bandit (UCB/Thompson) | pwnagotchi-zero, NeuroVulture | Best learning tier. KB-scale RAM, natural success/failure semantics. |
| Gene evolution | NeuroVulture `genes/` | Cheap long-horizon adaptation, no ML runtime. |
| On-device LLM | NeuroVulture TinyLlama, Sablina 0.8–3M | Personality only. |
| Offloaded LLM agent | Sablina OpenAI-compat, NeuroVulture picoclaw | Strategic charm when network available; must degrade. |

Notably, jayofelony's pwnagotchi **removed** the original A2C entirely
("destabilized the Wi-Fi firmware", poor battery) — learned policies are
valuable but must never be load-bearing for basic operation.

## Decision

1. **L0 — deterministic threshold orchestrator (always on).** Core action
   selection (hunt vs rest vs associate vs upload vs attack) is hard-state
   thresholds + phase machine (Sablina pattern). The device is fully
   functional with all learning disabled.
2. **L1 — bandits (armed, tiny).** Per-target Thompson Sampling with
   hand-crafted priors and persistence (pwnagotchi-zero pattern: 5GHz
   penalty, `DIRECT-` exclusion, RSSI cutoff) + a strategy-level UCB bandit
   (NeuroVulture pattern). KB-scale memory, implemented natively in the Rust core (ADR-0009) — no ML runtime.
3. **L2 — gene evolution (armed, offline).** JSONL gene store:
   crystallize→cross→mutate→prune with confidence scores and
   context-cosine selection (NeuroVulture `genes/strategy.py`). Runs as a
   maintenance task, never on the hot path.
4. **L3 — charm-only LLM (optional, armed).** Three-tier ladder (Sablina
   model): offloaded OpenAI-compatible API → on-device small model (Pi-class
   only) → **offline template fallback** so the pet is never silent. The LLM
   generates comments/flavor/mood narration **only**; it never selects
   actions, never touches the radio, and its output is rate-limited (battery).
5. **Emotion hysteresis** (NeuroVulture: 30s) between mood states so the pet
   doesn't flip-flop; mood is *derived* from L0–L2 state, never chosen by the
   LLM.

## Consequences

- **Positive:** decisions are reliable and testable; battery-friendly;
  personality survives offline; each tier can be disabled independently
  (arming, ADR-0002); no "destabilized firmware" failure mode — learned tiers
  are advisory overlays on a deterministic core.
- **Negative:** less "magical" than a full LLM agent; charm quality depends
  on template craft at the bottom tier (budget for it); three learning stores
  (bandit state, genes, manifests) need a unified persistence/migration story.