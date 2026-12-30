# ADR-0009: Target hardware & core language (v1) — ACCEPTED

- **Status:** **Accepted by owner 2026-12-30** — hardware: Raspberry Pi
  Zero W (the pwnagotchi-compatible class; Zero 2 W accepted as a drop-in
  faster variant). Language: **Rust core + Python 3.11+ for packages and
  plugins** (owner-accepted hybrid, superseding the original pure-Python
  proposal in §2).
- **Date:** 2026-12-30
- **Evidence:** `references/jayofelony/pwnagotchi` (README.md:4 — Zero 2W/3/4/5
     support; `defaults.toml` `iface = "wlan0mon"` + `agent.py:96-111`
     `mon_start_cmd` hook — capture on the **built-in** radio in monitor mode,
     no external adapter; internet via BT-tether/phone, not a second wifi);
     `references/wifi-sapper` + `references/Sablina-Tamagotchi-ESP32`
     (ESP32-class feasibility: brute force works but slow — per-credential
     blocking connects with 3s timeouts; no concurrent monitor+managed
     quality), `references/Bjorn`/`references/Ragnar` (nmcli/NetworkManager
     join + nmap-class scanning on Linux), `references/NeuroVulture`
     (hcxdumptool/hcxpcapngtool pipeline needs a Linux host).

## Context

wifikitty's three jobs have very different hardware demands:

| Job | Needs | Best class |
|---|---|---|
| L2 capture (handshake/PMKID, CSA/QoS-Null levers) | monitor mode + injection, raw frame control | both (ESP32 native; Linux via nl80211/hcdumptool) |
| Post-join attacking (scan, brute force, exfil) | TCP stack, nmap-class tooling, throughput | **Linux** (ESP32 brute force is slow/blocking) |
| Crack-sync + manifests + web UI | persistent storage, HTTP, potfile parsing | **Linux** |
| Pet layer + e-ink | GPIO/SPI, framebuffer | both |

Concurrent monitor + managed STA on one ESP32 radio is possible but
error-prone (channel-plan conflicts, frame drops — observed across the ESP32
references); on Linux it's two interfaces (built-in STA + USB monitor
adapter, or time-sliced vifs) — the jayofelony `ext_wifi` and Kestrel
dedicated-adapter patterns.

## Decision

1. **v1 target: Raspberry Pi Zero W (owner-accepted 2026-12-30)** — the
   pwnagotchi-compatible class (Zero 2 W runs the same image and is accepted
   as a faster drop-in). Capture runs on the **built-in radio in monitor
   mode** (`wlan0mon`, pwnagotchi `defaults.toml` pattern — no external
   adapter required); a cheap USB monitor adapter is an *optional accessory*
   for users who want concurrent capture+join. Rationale:
    - the entire capture-tool ecosystem (hcxdumptool, bettercap, hcxpcapngtool,
      hashcat-adjacent tooling) is Linux-native — reusing it *behaviorally*
      (subprocess/nl80211) keeps M1–M2 small while staying clean-room (ADR-0008);
    - post-join attacking (ARP discovery, service probes, brute force, exfil)
      is a solved problem on Linux (Bjorn/Ragnar/loki all prove the pipeline);
    - crack-sync, manifests, and the web/maintenance UI need a real OS;
    - Zero W/2W 512MB RAM is enough for Rust-native KB-scale bandits + template pet —
      ADR-0005 keeps the learning stack tiny; an LLM tier is explicitly
      Pi-class-optional (Zero 2W+) and off the v1 path.
    - **Resource ceilings (Zero W: single-core 1GHz, 512MB):** small curated
      wordlists + rate-limited brute force only (M3), no on-device cracking of
      captured material (that stays server/off-device per ADR-0004),
      template-first pet, passive-first presets as the default.
    - **Single-radio consequence:** brcmfmac does not do concurrent
      monitor+managed well (jayofelony captures on `wlan0mon` and gets
      internet via phone BT-tether, not a second wifi). The radio-driver
      **time-slices one interface**: monitor phase (capture levers) ↔ managed
      phase (join/attack, crack-sync, webhook) via `iw`/interface recreate,
      scheduled by the decider with pause-reasons and duty cycling. The
      optional USB adapter re-enables true concurrency without code changes
      (config `main.capture_iface`).
2. **Core language (owner-accepted hybrid): Rust core + Python 3.11+ for
   packages and plugins.**
   - **Rust** implements the engine core (state machine, dispatcher,
     manifests, reward, policy) and both radio drivers: memory safety without
     GC on a 512MB single-core Zero W, no interpreter in the hot path, and
     `arm-unknown-linux-gnueabihf` (ARMv6) cross-compilation from day one.
     The pure-core boundary survives intact: dependency-light core, all
     hardware I/O behind driver processes (ADR-0003).
   - **Python 3.11+** implements the plugin layer and auxiliary packages
     (crack-sync tools, wordlist builders, manifest utilities, provisioning
     portal glue) — the pwnagotchi ecosystem's contributor language, kept
     for the long tail of community actions.
   - **Plugin host isolation:** plugins run in a separate CPython host
     process talking to the Rust core over the typed event bus / plan-file
     contract (ADR-0003 + ADR-0007) — a crashing third-party plugin cannot
     take down the engine, and the core embeds no interpreter (pwnagotchi's
     in-process plugin registry is the anti-pattern here; its per-plugin
     event-queue isolation is the pattern to keep).
   - **Codegen serves both sides** (ADR-0007): the action catalog emits Rust
     validation/dispatch tables *and* Python SDK stubs, so schema and
     gate cannot drift across the two languages.
   - **OS/toolchain baseline:** Raspberry Pi OS Lite (bookworm, 32-bit) —
     python3.11 available; CI builds/tests on host (x86_64) and cross-
     compiles for ARMv6, with on-device smoke tests at M1.
3. **ESP32-S3 variant deferred** to a later milestone: same action-catalog
   schema (ADR-0007) and same engine contracts, re-implemented in C/C++
   behind the HAL. The plan documents it as a supported *target class*, not a
   v1 commitment.
4. **Power management is a first-class feature** (loki's missing-battery-code
   is the cautionary tale): battery ADC monitoring, pause-reasons (Ragnar
   pattern: low battery / charging / crack-pending), duty-cycle scheduling,
   e-ink deep-idle.

## Alternatives considered

- **ESP32-first (loki/sapper style):** rejected for v1 — concurrent
  monitor+managed is fragile, brute-force throughput and crack-sync are
  weak, and the tool ecosystem must be re-implemented by hand. Kept as the
  deferred variant (keychain form factor is a real future goal).
- **Pi 5 / heavier board:** rejected for v1 battery/size/cost; the
  decider/radio decoupling (ADR-0003) means a later "big brother" build can
  run learned policies (kestrel-style torch stack) without engine changes.
- **Pure-Python core (this ADR's original proposal):** superseded by the
  owner's hybrid decision — Python plugin velocity is kept, but the core and
  drivers move to Rust for safety/performance on Zero W-class hardware.
- **Rust core:** rejected for v1 contributor velocity; the pure-core boundary
  keeps the door open.

## Consequences

- **Positive:** fastest path to a working autonomous device; every reference
  pipeline has a Linux precedent to re-implement cleanly; battery life is
  manageable with pause-reasons + duty cycling.
- **Negative:** v1 is pocket-sized, not keychain-sized; ~4–8h battery on a
  2000mAh cell with active levers (mitigation: passive-first presets,
  solar/charger docks as accessories); **dual-toolchain CI** (cargo fmt/
  clippy/test + ruff/mypy/pytest) and a versioned Rust↔Python IPC contract
  that must evolve deliberately (codegen from ADR-0007's catalog is the
  mitigation); ARMv6 cross-compilation friction (mitigated: host-first CI,
  on-device smoke tests at M1).
- **Open:** owner sign-off still required on **language** before M0 starts
  (PROJECT_PLAN.md §10); hardware is settled. If the owner later prefers
  ESP32-first, ADR-0006/0007 survive intact; ADR-0009 is superseded and
  M1–M3 re-scope.