# ADR-0008: License strategy — MIT core, clean-room discipline

- **Status:** Accepted (2026-12-30)
- **Date:** 2026-12-30
- **Evidence:** `NOTICE` (verified licenses of all 14 reference repos);
     `references/Ragnar/LICENSE` (dual: MIT Part A + non-commercial Part B);
     NeuroVulture (README claims MIT, **no LICENSE file**).

## Context

The reference landscape is license-mixed:

- **MIT:** Bjorn, cyd_loki, FlipperAgent, pwnagotchi-zero, pwnagotchi_plugins,
     triclops, wifi-sapper, pwnhyve, Ragnar (Part A).
- **GPL-3.0:** pwnagotchi (jayofelony), kestrel, pwn-companion.
- **GPL-2.0:** Sablina-Tamagotchi-ESP32.
- **Dual/non-commercial:** Ragnar Part B (attribution required, no paid
     resale).
- **Unlicensed:** NeuroVulture (all-rights-reserved by default).

Ideas and protocol behavior are not copyrightable; copied code is. wifikitty
aims for maximum adoption (including commercial/embedded use) while staying
clean.

## Decision

1. **wifikitty core: MIT.**
2. **GPL-family repos (pwnagotchi, kestrel, pwn-companion, Sablina) are
   design references only** — no code copied into the core. Behaviors are
   re-implemented from specs/observations (clean-room), never pasted.
3. **Inspiration-only list:** Ragnar Part B and NeuroVulture join the same
   category until their licensing is clarified (do not copy code; do not
   import even small snippets).
4. **Future GPL-derived plugins** (if any) live in a separate repository or
   a clearly-marked directory with a GPL-compatible license — never mixed
   into the MIT core.
5. **`NOTICE` is maintained** (every reference, upstream URL, verified
   license, verification date) and `CONTRIBUTING.md` states the clean-room
   rule + license of contributions (inbound = out).

## Consequences

- **Positive:** broadest adoption; no copyleft surprises for downstream
  embedders; a defensible provenance story for an autonomous-transmit device
  (legal reviewers care about what code did what).
- **Negative:** contributors who want to paste a fix from pwnagotchi must
  re-implement instead (review must enforce this — lint/review checklist
  item); slightly slower feature velocity on capture-lever parity features.
- **Neutral:** if the project later accepts GPL code deliberately, the
  license question resurfaces as a new ADR (superseding this one).