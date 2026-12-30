# ADR-0006: WPA3-era capture — PMF-aware levers

- **Status:** Accepted (2026-12-30)
- **Date:** 2026-12-30
- **Evidence:** `references/pwnagotchi-zero` (`deauth/beacon_flood.c:153-232`
     CSA-spoofed beacon; `PwngService.java:245,334-382` pre-scan + EAPOL-count
     verification), `references/wifi-sapper` (ADR-0126 PMF-aware deauth
     suppression, ADR-0132 QoS-Null `qos_null.cpp`, ADR-0110 clientless PMKID
     solicitation, ADR-0134 BTM experimental),
     `references/pwnagotchi_plugins` (ProbeNpwn quiet-association suite:
     PMKID-via-assoc with correct RSN IE, auth harvest, reassociation, WPS,
     adaptive mode, dry-run), `references/pwnhyve` (`plugins/WiFi/wifi.py:224-248`
     bettercap association capture), surveys in `docs/research/`.

## Context

Plain deauth bursts silently fail against PMF/802.11w-protected networks —
Sablina and NeuroVulture both lack PMF handling and "fail silently" on WPA3
targets. The references collectively demonstrate four working techniques:

1. **CSA lure** (pwnagotchi-zero, best in survey): spoof a beacon from the
   AP's MAC carrying SSID + DSSS Param Set + **CSA IE (tag 37, "switch to
   channel X")**, alternating deauth-on-AP-channel with the CSA beacon so
   PMF-protected clients *voluntarily* reconnect on the watched channel,
   forcing EAPOL — no association needed, works on SAE targets too.
2. **QoS-Null stimulation** (wifi-sapper ADR-0132): for PMF-required or
   otherwise quiet clients.
3. **Quiet association** (ProbeNpwn): association/reassociation probes with
   **correct RSN Information Elements** to elicit PMKID or M1 without any
   deauth; WPS PIN capture where available; adaptive mode switches
   tactics on real-time success rate; dry-run for validation.
4. **Clientless PMKID solicitation** (wifi-sapper ADR-0110) and bettercap
   session association (pwnhyve) as complements.

Also: pre-scan client checks with decaying blacklists (pwnagotchi-zero — big
battery saver: don't attack APs with no clients), clean-target filters
(skip Wi-Fi Direct/hotspots), and **capture acceptance verified by
EAPOL/PMKID counts** ("no false positives").

## Decision

1. Capture levers, **each default-off and armed** (ADR-0002): `passive`,
   `deauth`, `csa_lure`, `qos_null`, `pmkid_solicit`, `assoc` (quiet
   association suite).
2. **PMF-aware lever selection** in the decider: on PMF-required BSSes,
   suppress plain deauth; prefer `csa_lure` → `qos_null` → `pmkid_solicit` →
   `assoc` in that order, falling back to passive-only (wifi-sapper ADR-0126
   selection logic, extended with pwnagotchi-zero's CSA technique).
3. **Pre-scan gating:** 5s client-activity check before any active lever;
   empty APs blacklisted with decaying expiry.
4. **Verified acceptance:** a capture counts only when EAPOL M1/M2 or a
   valid PMKID is observed in the pcap (hcxpcapngtool-style validation,
     NeuroVulture `wifi/handshake.py` precedent) — no false-positive XP.
5. **Frame construction lives in the radio-driver** (ADR-0003) with
   **fixture-based unit tests** for every frame builder (raw 802.11
   construction is fragile — pwnagotchi-zero's hand-rolled frames and loki's
   fixed-array wordlists are the cautionary tales).
6. Per-AP `huntScore` memory (Sablina `wifi_audit.h:328-351` model) feeds L1
   bandit priors (ADR-0005).

## Consequences

- **Positive:** works on WPA2 *and* WPA3/PMF environments — rare among the
     references; battery-efficient via pre-scan gating; no false rewards.
- **Negative:** six levers = a large test matrix (mitigated by the simulation
     harness + fixture tests, §7 of PROJECT_PLAN.md); CSA lure is
     region/channel-plan sensitive (config-gated); WPS is largely dead on
     modern APs (kept as a cheap optional lever).