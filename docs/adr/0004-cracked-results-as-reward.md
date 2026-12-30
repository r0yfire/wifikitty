# ADR-0004: Cracked results are the reward signal

- **Status:** Accepted (2026-12-30)
- **Date:** 2026-12-30
- **Evidence:** `references/kestrel` (`plugins/wpa-sec.py`, `recovered.py`),
  `references/wifi-sapper` (`cracked_sync.cpp`, ADR-0059/0061/0070/0072,
  `submitted_manifest.cpp`), `references/NeuroVulture` (`brain/reward.py`,
  `genes/`), `references/cyd_loki` (`loki_score.cpp`),
  `references/Sablina-Tamagotchi-ESP32` (Telegram off-device cracking).
  Survey cross-cutting analysis in `docs/research/survey-pets.md`.

## Context

**This is the gap every reference repo leaves open — and wifikitty's novel
contribution:**

- Kestrel downloads cracked results into a local potfile and renders
  recovered-vs-uncaptured on a map — but results are **display-only, never
  fed back into the agent's reward**.
- wifi-sapper has the best mechanics (per-BSSID manifests of
  captured/submitted/cracked, skip-already-cracked targeting, backoff for
  never-captured APs, rotated-PSK reverification) but its reward/strategy
  layer doesn't consume cracks either.
- NeuroVulture's composite reward is **epoch-level capture telemetry only**;
  its gene loop crystallizes on telemetry reward, not on whether anything
  was ever cracked.
- Sablina ships handshakes off-device via Telegram; results never return.
- cyd_loki's XP system rewards *local* events (port found, service cracked
  on-device) — closest in spirit, wrong layer.

## Decision

1. **Per-target manifests** (JSONL, append-only, deduped by BSSID/host):
   `captured` → `submitted` → `cracked` state machine, persisted across
   reboots (wifi-sapper + loki NVS-persistence precedent).
2. **Crack-sync backends** (pluggable, offline-first): `wpa-sec`, `pwncrack`,
   local potfile watcher, and a manual-import path. Sync is opportunistic
   (when network/charger available); manifests make sync lossless.
3. **Reward = composite(telemetry, crack_outcome)** with YAML-configurable
   weights (NeuroVulture `reward_weights.yaml` model), including penalty
   terms (blindness, inactivity, boredom). Crack outcomes enter at **two
   timescales**:
   - *fast*: per-target Thompson Sampling success/failure counts update on
     capture attempts (telemetry) and are **corrected** when crack results
     arrive (a "success" that never cracked decays; a crack retroactively
     boosts the target's strategy gene confidence);
   - *slow*: gene crystallization/cross/mutation (NeuroVulture loop) consumes
     crack-validated reward only — strategies that actually produce crackable
     material win.
4. **Targeting policy:** skip already-cracked targets (wifi-sapper ADR-0059);
     exponential backoff for never-captured (ADR-0070); rotated-PSK
     reverification (ADR-0072) to avoid wasting effort on changed passwords.
5. **Pet feedback:** cracks are the highest-XP event tier (loki:
     `addServiceCracked +100`), driving mood ladder, kill feed, and comments —
     the visible "the pet is learning" loop.

## Consequences

- **Positive:** a genuinely new capability vs all 14 references; learning
     signal correlates with *useful* captures, not just noisy ones; battery
     saved by skip-cracked targeting.
- **Negative:** delayed reward (hours) — mitigated by the two-timescale
     design; backend availability varies — offline-first manifests; cracked
     passwords are sensitive — secret hygiene rules (ADR-0002 §5) apply to
     potfiles and manifests (encrypted-at-rest option, identity-only
     webhooks).