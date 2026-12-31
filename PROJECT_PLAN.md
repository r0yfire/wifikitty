# wifikitty — Project Plan

> **Status: v1.2** (2026-12-30). All 4 reference surveys persisted
> (`docs/research/`); ADR-0001…0009 recorded (`docs/adr/`); architecture (§8)
> and milestones (§9) defined. **All owner decisions recorded — ADR-0009
> accepted 2026-12-30: Raspberry Pi Zero W hardware (pwnagotchi-compatible
> class) + Rust core with Python 3.11+ packages and plugins.** No open owner
> decisions remain; the plan is ready for M0.
>
> **Grounding:** every design choice below cites evidence from the 14
> reference repos in `references/` (gitignored study clones; licenses in
> [`NOTICE`](NOTICE)). Full survey reports: [`docs/research/`](docs/research/).

---

## 1. Vision

wifikitty is a **non-interactive, autonomous Wi-Fi security pet**: a
buttonless, battery-powered device with an e-ink face that operates for days
without human input and does three things in one loop:

1. **Captures** WPA/WPA2 key material at layer 2 (full/half handshakes +
   PMKIDs) while roaming — the pwnagotchi job.
2. **Joins and attacks** networks it is authorized to test: after
   association it discovers services, probes credentials, and collects
   findings — the Bjorn job, which no pwnagotchi derivative does today.
3. **Learns from the crack feedback loop**: captured material is cracked
   (locally or via a server such as wpa-sec), and *cracked-or-not becomes
   the reward signal* that evolves the pet's mood, XP, and strategy — the
   gap every reference repo leaves open (Kestrel collects cracks but never
   feeds them back; the others never see them).

**Non-goals (v1):** cloud dependency, human-in-the-loop confirmation UIs,
BLE/Sub-GHz/NFC radios, WPA3-SAE cracking, multi-device mesh, mobile app.

**Buttonless constraint (defines the whole safety model):** there are no
buttons, so *safety comes from configuration, not from a human pressing
stop*. Capabilities ship in every build but transmitting requires an explicit,
recorded arm-set at provisioning time (wifi-sapper ADR-0029 model), with
risk tiers, rate limits, and allow/deny lists enforced by a single validated
dispatch path (triclops model).

## 2. Prior-art matrix

| Repo | License | What wifikitty takes from it |
| --- | --- | --- |
| [Bjorn](https://github.com/infinition/Bjorn) | MIT | Post-join autonomous attack orchestrator: declarative JSON action registry (module/class/port/parent), parent/child action gating (bruteforce→steal), per-(host,action) retry-delay bookkeeping, EPD driver-normalization layer (`epd_helper.py`), loot directory taxonomy, contextual random comments (`comment.py`) |
| Ragnar | MIT + non-commercial supplemental terms (dual license — **inspiration only**, don't copy Part B code) | Per-action watchdog timeout (`_execute_with_timeout`); Wi-Fi connection supervisor with captive-portal AP-mode fallback + auto-rejoin (`wifi_manager.py`) — the buttonless provisioning precedent; headless guard-before-import (`headlessRagnar.py`); pause-reason gating; known-IP new-host detection; fail-fast config verification |
| [cyd_loki](https://github.com/brainphreak/cyd_loki) | MIT | The pet-reward loop to port: event→XP→NVS persistence→mood→sprite (`loki_score.cpp`, `loki_pet.cpp`); dual-core task-pinning isolation; ARP-table host discovery; bitmask openPorts/crackedPorts + attackPhase/attackPortIdx crash-safe resume; typed phase/status enums; themed kill feed; embedded web UI for constrained devices |
| [pwnagotchi](https://github.com/jayofelony/pwnagotchi) | GPL-3.0 | SQLite upload state machine + `.pcapng.cracked` sidecars + potfile sync (`wpa-sec.py`); per-plugin event queues isolating slow plugins (`plugins/__init__.py`); `on_internet_available` connectivity-gated batching; `Automata` mood state machine + `voice.py` quotes as zero-compute pet layer; channel strategy = exploit-known + explore-random; personality knobs (deauth/associate/min_rssi/throttle_*); A2C removed — "destabilized the Wi-Fi firmware" |
| [pwnagotchi_plugins](https://github.com/AlienMajik/pwnagotchi_plugins) | MIT (probenpwn declares GPL3 — inconsistent) | ProbeNpwn quiet-association suite: minimal hand-built RSN IE (AKM PSK/SAE) assoc/reassoc PMKID probes before any deauth; WPA3-downgrade/FT/TDLS/mesh/EAPOL-injection/null-data/CSA/PS-poll/MIMO + PMF RSN-corrupt/frag variants; tactical/maniac/adaptive modes switching on measured success-rate vs density; mobility-score param scaling; dry_run + per-AP AdaptiveTokenBucket + persistent blacklist/cooldowns + system-load/battery gating; WPS PIN scraping via bully/reaver |
| [pwn-companion](https://github.com/wsvdmeer/pwn-companion) | GPL-3.0 | Thin-client brain-offload over BT-PAN (UDP announce → WS connect); UCB1-with-pull-decay channel bandit (`BanditCore.kt`); crackability grading (pmkid/eapol/partial) + hashcat-22000 sidecars **at capture time**; `.gps.json` sidecars with channel-derived band + late-fix backfill; on-phone battery-aware cracking engine; live `capture_history`/`cracked` event push |
| [pwnagotchi-zero](https://github.com/dotberg/pwnagotchi-zero) | MIT | **CSA-spoofed beacon deauth that defeats PMF/802.11w** (`deauth/beacon_flood.c:153-232`); per-AP Thompson Sampling with hand-crafted priors and persistence (`PwngBrain.java:124-173`); pre-scan client check + decaying blacklist; capture acceptance verified by EAPOL count |
| NeuroVulture | **none (ambiguous)** | Gene crystallize→cross→mutate→prune loop with confidence + context-cosine selection (`genes/strategy.py`); YAML-weighted composite reward with boredom/penalty terms (`brain/reward.py`); emotion hysteresis (30s) decoupling personality from learning; JSONL location-aware strategy memory |
| [kestrel](https://github.com/aluminum-ice/kestrel) | GPL-3.0 | **Decider/radio-driver decoupling via override file** (`agent/controller.py` writes `scan-override.json`; radio process is crash-isolated and watchdogged); versioned agent env spec with promotion margin + scripted-baseline fallback (`agent/spec.py`); logged-propensity exploration (`agent/explore.py`); wpa-sec potfile as cracking-reward source (`plugins/wpa-sec.py`); plugin capability/permission declarations + hook versioning |
| [FlipperAgent](https://github.com/jonastbrg/FlipperAgent) | MIT | Static tool risk table w/ default-MEDIUM for unknowns (`core/risk.py`); disk-mediated campaign pipeline w/ bounded iterations, scope objects, target-expansion trees (`core/campaign.py`); "model decides WHAT, script handles HOW" deterministic layers; injection sanitization + secret redaction before logging (`core/sanitize.py`); independent attack side-channel so control and RF never block each other |
| [triclops](https://github.com/morepriyam/triclops) | MIT | **Generated action catalog** with typed params + `danger` bit, derived from the device's own command table so schema/gate/UI never drift (`registry.py`→`tools.json`); single validated dispatch path rejecting control chars/enums/ranges before hardware writes (`dispatch.py`); rule-based intent short-circuit; control-plane bind/token policy |
| [wifi-sapper](https://github.com/Isonimus/wifi-sapper) | MIT | **The buttonless safety + reward model**: headless-first engine spine (display/input are observers, never control flow); captive-portal first-boot provisioning w/ MAC-derived SSID + auto re-provision fallback; default-off per-capability arms recorded at provisioning; PMF-aware attack selection (suppress deauth on PMF, prefer QoS-Null/solicitation/BTM); full cracked-result loop (per-BSSID manifests, skip-cracked targeting, never-captured backoff, rotated-PSK reverify); identity-only webhooks; ADR/quality-bar governance culture |
| Sablina-Tamagotchi-ESP32 | GPL-2.0 | **LLM-as-charm, thresholds-as-decisions** agent split (`agent_tools.h`: LLM writes flavor, `agent_decide_tool()` picks actions from hard state thresholds); 3-tier personality engine (online LLM → on-device LLM → offline templates) so the pet is never silent; coin economy linking captures to pet needs; deauth-under-attack defensive watchdog |
| [pwnhyve](https://github.com/HonestLocksmith/pwnhyve) | MIT | bettercap association-based capture complement; folder-per-plugin layout; event-driven face swapping as minimal personality hook; post-join attack catalog (`plugins/WiFi/hammer.py`) |

## 3. Design principles (settled by survey evidence)

- **P1 — Headless-first spine.** The engine never depends on display,
  input, or network. E-ink, web UI, and webhooks are observers on an event
  bus; a dead display must not stop the hunt (wifi-sapper ADR-0001/0021/0045).
- **P2 — Safety from configuration.** Default-off capability arms, set only
  at provisioning and persisted; every action carries a risk tier; a single
  validated dispatch path enforces scopes, rate limits, and allow/deny lists;
  unknown actions default to the *higher* risk tier (wifi-sapper ADR-0029;
  triclops dispatch; FlipperAgent risk table).
- **P3 — Decider ≠ radio driver.** The learning/decision layer never touches
  hardware; it writes a versioned plan (override file / spec), and a
  crash-isolated radio driver executes it under a watchdog. Spec version
  bump ⇒ fall back to scripted baseline (kestrel `agent/spec.py`,
  `controller.py`; FlipperAgent UART side-channel as the isolation precedent).
- **P4 — Cracked results are the reward.** Per-BSSID manifests of
  captured/submitted/cracked; skip-cracked targeting; exponential backoff for
  never-captured targets; rotated-PSK reverify; reward = composite of capture
  telemetry **plus crack outcomes** (wifi-sapper `cracked_sync.cpp` +
  NeuroVulture `reward.py` + kestrel potfile — merged, which is the
  novel contribution).
- **P5 — Tiered "AI", LLM never decides.** Core action selection is
  deterministic thresholds (Sablina `agent_decide_tool()`); learning is
  bandit-grade (Thompson/UCB per-AP + strategy-level, KB-scale RAM);
  long-horizon adaptation is gene evolution over a JSONL store; an LLM —
  on-device small model or offloaded — only generates charm/comments and
  degrades to offline templates (Sablina's 3-tier ladder; NeuroVulture's
  hysteresis + template fallback).
- **P6 — WPA3-era capture.** PMF-aware attack selection: CSA-spoofed beacon
  deauth (pwnagotchi-zero), QoS-Null stimulation, clientless PMKID
  solicitation, quiet association with correct RSN IEs (ProbeNpwn); deauth
  suppressed where PMF is required (wifi-sapper ADR-0126).
- **P7 — Generated action catalog.** Actions are declared once (typed params,
  danger bit, scope class) and the schema, gate, UI, and docs are generated
  from that declaration so they cannot drift (triclops registry; FlipperAgent
  ModuleRegistry; kestrel plugin declarations).
- **P8 — Clean-room where licenses demand it.** Ideas and protocol behavior
  are not copyrightable; copied code is. pwnagotchi/kestrel/pwn-companion
  (GPL-3.0) and Sablina (GPL-2.0) inform *design only*; wifikitty aims for
  an MIT core with no derived-code contamination (see §5).

## 4. Reference survey summaries

- [`docs/research/survey-pets.md`](docs/research/survey-pets.md) — Sablina,
  NeuroVulture, kestrel, pwnagotchi-zero, pwnhyve + cross-cutting AI-tier
  analysis.
- [`docs/research/survey-agents.md`](docs/research/survey-agents.md) —
  FlipperAgent, triclops, wifi-sapper + buttonless safety/provisioning
  patterns.
- [`docs/research/survey-bjorn.md`](docs/research/survey-bjorn.md) — Bjorn,
  Ragnar, cyd_loki: post-join attack orchestration, timeout/pause patterns,
  Wi-Fi supervisor with portal fallback, pet-reward loop. Cross-repo gap:
  none of the three does L2 capture — wifikitty supplies that layer via
  Bjorn-style action registry + loki-style reward sink.
- [`docs/research/survey-pwnagotchi.md`](docs/research/survey-pwnagotchi.md)
  — jayofelony fork, ProbeNpwn, pwn-companion: capture pipeline,
  quiet-association suite, wpa-sec/pwncrack crack-sync flows, plugin
  isolation, brain-offload pattern. *(main-session direct reads verified)*

## 5. License strategy (per ADR-0008)

- **wifikitty core: MIT** (matches the majority of prior art — Bjorn,
  ProbeNpwn, wifi-sapper, triclops, FlipperAgent, pwnagotchi-zero are all
  MIT — and keeps the door open for embedded/commercial use).
- GPL-family repos (pwnagotchi, kestrel, pwn-companion, Sablina) are
  **design references only**; no code copied from them into the core. Any
  future GPL-derived *plugin* lives in a separate repo/directory with its own
  license (see NOTICE implications).
- `NOTICE` records every reference repo, upstream URL, and verified license.
- NeuroVulture has **no LICENSE file** — its patterns are used as ideas only
  until the author clarifies; do not copy code from it.
- Ragnar is **dual-licensed** (MIT for Bjorn-derived code + non-commercial
  supplemental terms for its own code) — treat Part B as inspiration-only,
  like NeuroVulture.

## 6. Repository organization

```
wifikitty/
├── README.md               # what it is, status, quickstart, legal note
├── PROJECT_PLAN.md         # this document
├── LICENSE                 # MIT (target)
├── NOTICE                  # reference-repo licenses & attribution
├── CONTRIBUTING.md         # how to contribute actions, plugins, docs
├── CODE_OF_CONDUCT.md
├── SECURITY.md             # vulnerability disclosure (authorized-use framing)
├── .github/
│   ├── workflows/          # CI: lint, typecheck, tests, build, docs
│   ├── ISSUE_TEMPLATE/
│   └── PULL_REQUEST_TEMPLATE.md
├── docs/
│   ├── adr/                # architecture decision records (wifi-sapper culture)
│   ├── research/           # reference surveys (this phase's output)
│   ├── architecture.md     # system design (P1–P8 made concrete)
│   ├── security-model.md   # arms, risk tiers, secret handling
│   └── hardware.md         # supported boards, BOM, assembly
├── src/                    # Rust core engine + radio/join drivers (ADR-0009)
├── actions/                # generated-catalog action definitions + impls
├── plugins/                # Python 3.11+ plugin host SDK + community plugins
├── pet/                    # mood/XP/economy/personality layer
├── tools/                  # auxiliary Python packages (crack sync, wordlists, manifest tools)
├── tests/                  # unit + host-testable engine tests + sim harness
├── config/                 # example configs, reward weights, arm presets
└── references/             # gitignored study clones (see NOTICE)
```

## 7. Code-hygiene standards

- **Two-language split (ADR-0009, accepted):** Rust core + drivers;
  Python 3.11+ plugin host and auxiliary packages. Plugins run in an
  isolated CPython host process — the Rust core embeds no interpreter, so a
  crashing plugin cannot take down the engine.
- Lint + format + type checks enforced in CI for **both toolchains**:
  `cargo fmt` / `clippy` / `test` (Rust) and `ruff` / `mypy` / `pytest`
  (Python); ARMv6 (`arm-unknown-linux-gnueabihf`) cross-compile check in CI
  with on-device smoke tests from M1.
- **Host-testable engine**: pure state-machine core with injected I/O
  interfaces so the whole hunt/crack loop runs under `cargo test` on a
  laptop (wifi-sapper's native host-test approach; NeuroVulture's
  `tests/test_brain.py`, `test_genes.py` precedent); plugin host tested
  under pytest.
- Simulation harness for radio behavior (fake AP/client/cracker backends) so
  CI never needs hardware.
- **Contract (wiring) tests are mandatory (owner directive 2026-12-31):**
  every producer→consumer seam is tested across the seam, not just each half
  in isolation — catalog codegen→Rust `ActionSpec` + Python SDK;
  radio-driver→capture acceptance→manifests; engine events→reward/pet
  consumers; manifests→crack-sync backends→composite reward;
  identify/services→attack gating inputs; plugin SDK↔plugin host dispatch;
  pet state→e-ink face rendering. Contract tests run on the host under
  `cargo test` + `pytest` and are enforced in CI.
- Conventional commits; scoped PRs; every non-obvious decision gets an ADR
  (`docs/adr/NNNN-title.md`) with status/context/decision/consequences.
- Docs-as-code: `docs/architecture.md`, `docs/security-model.md`,
  `docs/hardware.md` updated in the same PR as behavior changes.
- Secrets policy: no plaintext credentials on served surfaces or in logs;
  webhook payloads identity-only (wifi-sapper ADR-0023/0035/0037); redaction
  in the logging path (FlipperAgent `core/sanitize.py`).
- Versioned plugin/action API with hook-version negotiation (kestrel
  `plugins.py` declarations model) so third-party actions can't break the
  engine.

## 8. System architecture (per ADR-0001…0009)

### 8.1 Process layout

```
┌──────────────────────────────────────────────────────────────┐
│ wifikitty engine daemon  (headless-first, ADR-0001)          │
│  ├── core/event_bus        typed events; surfaces are        │
│  │                         observers, never control flow     │
│  ├── core/state_store      manifests, bandit state, genes,   │
│  │                         loot taxonomy (JSONL/SQLite)      │
│  ├── policy/decider        L0 thresholds + L1 bandits +      │
│  │                         L2 genes → writes versioned       │
│  │                         PLAN files; never touches radios  │
│  ├── dispatcher            single validated path (ADR-0002): │
│  │                         schema check → arm → risk tier →  │
│  │                         rate limit → scope → invoke       │
│  ├── actions/              generated catalog (ADR-0007):     │
│  │                         capture levers + post-join        │
│  │                         attacks + maintenance actions     │
│  ├── reward/               manifests + crack-sync + composite│
│  │                         reward (ADR-0004)                 │
│  └── pet/                  XP/mood/economy/kill-feed/        │
│                            comments (ADR-0005 L3, charm-only)│
└───────────┬──────────────────────────────┬───────────────────┘
            │ plan files / events          │ event bus (read-only)
┌───────────▼──────────────┐  ┌────────────▼───────────────────┐
│ radio-driver (isolated,  │  │ join-driver (isolated,         │
│  watchdogged, ADR-0003)  │  │  watchdogged)                  │
│  built-in radio (single  │  │  managed STA (built-in wifi):  │
│   radio, time-sliced):   │  │   join w/ retry budget +       │
│   passive capture        │  │   captive-portal fallback      │
│   CSA-lure deauth burst  │  │   (Ragnar wifi_manager)        │
│   QoS-Null stimulation   │  │   ARP-table host discovery     │
│   PMKID solicitation     │  │   port scan → service identify │
│   quiet association      │  │   brute-force (timeout-wrapped)│
│   (RSN IE correct)       │  │   file exfil (armed)           │
│  frame builders unit-    │  │   loot dir taxonomy            │
│   tested w/ fixtures     │  │                               │
└──────────────────────────┘  └─────────────────────────────────┘
            │ optional surfaces (all crash-isolated)
┌───────────▼───────────────────────────────────────────────────┐
│ e-ink renderer service (driver-normalized, Bjorn epd_helper   │
│  pattern) · web/maintenance UI · webhook notifier             │
│  (identity-only payloads) · optional LLM charm tier           │
└───────────────────────────────────────────────────────────────┘
```

### 8.2 Radio strategy (pwnagotchi-compatible single-radio, ADR-0009)

Target hardware is **Raspberry Pi Zero W** (pwnagotchi-compatible class;
Zero 2 W runs the same image). Like pwnagotchi, capture runs on the
**built-in radio in monitor mode** (`wlan0mon` pattern) — no external adapter
required. brcmfmac does not do concurrent monitor+managed well (jayofelony
captures on `wlan0mon` and gets internet via phone BT-tether), so:

- **Default: time-sliced single radio.** The radio-driver alternates one
  interface between a **monitor phase** (all L2 capture levers, ADR-0006) and
  a **managed phase** (join/attack pipeline, crack-sync, webhook). The decider
  schedules phase transitions with pause-reasons and duty cycling; capture
  acceptance and manifests make brief gaps lossless.
- **PMF-aware lever selection** within monitor phases: deauth suppressed on
  PMF BSSes; prefer CSA-lure → QoS-Null → PMKID-solicit → quiet-assoc →
  passive.
- **Optional accessory: USB monitor adapter** restores true concurrency
  (capture on the adapter, join on built-in) with zero code changes — selected
  via `main.capture_iface` config (jayofelony `ext_wifi` / Kestrel
  dedicated-adapter pattern).
- Zero W resource ceilings (single-core 1GHz, 512MB): small curated wordlists
  + rate-limited brute force, no on-device cracking of captured material
  (server/off-device per ADR-0004), template-first pet, passive-first default
  presets.

### 8.3 Capture pipeline (L2)

`decider plan → radio-driver scan (pre-scan client gate, decaying
blacklist — pwnagotchi-zero) → lever selection (PMF-aware) → capture →
verified acceptance (EAPOL M1/M2 or valid PMKID count — no false-positive
XP) → manifest append (captured) → submit to crack backend (armed) →
manifest (submitted)`.

Captures are **graded for crackability at capture time** (`quality`:
pmkid/eapol/partial) with hashcat-22000 sidecars so the crack loop never
re-parses pcaps (pwn-companion pattern); uploads/downloads are batched in
connectivity-gated windows (jayofelony `on_internet_available` pattern);
upload queue is a SQLite state machine with skip-until-reload semantics
(wpa-sec.py pattern).

### 8.4 Post-join attack pipeline (L3–L7, the Bjorn layer)

`join (retry budget → portal fallback → auto-rejoin) → ARP-table host
discovery (loki pattern, firewall-proof) → port scan → service identify →
parent/child action gating (Bjorn `b_parent`: brute-force success → exfil
child) → per-(host,action) retry-delay bookkeeping (battery) → every action
watchdog-wrapped (Ragnar `_execute_with_timeout`) → loot taxonomy
(data/output/{scan_results, crackedpwd, data_stolen, vulnerabilities} —
Bjorn pattern, typed manifests instead of CSV) → new-host detection via
known-IP set triggers event-driven re-attack (Ragnar pattern)`.

### 8.5 Cracking reward loop (the novel wiring, ADR-0004)

`crack-sync (wpa-sec | pwncrack | local potfile | manual import;
opportunistic, offline-first) → manifest update (cracked) → composite
reward = f(telemetry, crack_outcome) [YAML weights] → L1 bandit correction
(retro-boost/decay per target) + L2 gene crystallization (crack-validated
reward only) → pet XP/mood/kill-feed (cracks = highest XP tier, loki
pattern) → targeting policy: skip-cracked, never-captured backoff,
rotated-PSK reverify (wifi-sapper ADR-0059/0061/0070/0072)`.

Two timescales by design: fast telemetry bandit (seconds–minutes), slow
crack-validated gene evolution (hours–days).

### 8.6 Safety & provisioning (buttonless, ADR-0002)

First boot with no saved network → **captive portal** (MAC-derived SSID,
wifi-sapper pattern) to set wifi creds, crack-backend keys, webhook, and
**arm toggles** (all default-off, plain-language warnings, presets:
"passive only" / "home lab" / "field day"). 3× STA-join failure →
auto-portal re-provision (Ragnar + wifi-sapper). Runtime enforcement:
single validated dispatch path, per-action risk tiers (unknown = HIGH),
rate limits/burst caps/daily transmit budgets, SSID/BSSID allow-deny lists,
RSSI floor. Secrets hygiene: no plaintext creds on surfaces/logs,
identity-only webhooks, redaction in logging path.

### 8.7 Pet & personality layer (ADR-0005)

XP/mood/economy derived from L0–L2 state via mood ladder + hysteresis
(NeuroVulture 30s); themed kill-feed with timestamps (loki pattern);
comments from a 3-tier ladder: offloaded LLM → on-device small model
(Pi-class, armed) → offline templates (Sablina ladder) so the pet is never
silent. LLM writes flavor only; never selects actions.

### 8.8 Persistence layout

```
/var/lib/wifikitty/
├── manifests/        per-target JSONL: captured/submitted/cracked states
├── bandit/           L1 state (per-target Thompson + strategy UCB)
├── genes/            L2 gene store (JSONL: params, confidence, context)
├── loot/             data_stolen/, findings/, reports/ (taxonomy above)
├── potfile/          local cracked pool (sensitive — hygiene rules apply)
├── state/            engine state, pause-reasons, arm config (versioned)
└── logs/             audit ring buffer + JSONL (redacted)
```

## 9. Milestone roadmap

Sequenced so every milestone ships something demoable and the riskiest
integration (reward loop) lands early. T-shirt sizing assumes one committed
maintainer + contributors; hardware and language are **settled (ADR-0009
accepted 2026-12-30)**.

| # | Milestone | Scope | Exit criteria (demo) | Size |
|---|---|---|---|---|
| M0 | Scaffolding & governance | Dedicated git repo; CI (cargo fmt/clippy/test + ruff/mypy/pytest; ARMv6 cross-compile); action-catalog schema v0 + codegen skeleton (Rust tables + Python SDK stubs); ADRs 0001–0009 accepted; simulation harness (fake AP/client/cracker); docs skeleton | CI green on host; catalog validates a dummy action end-to-end in both languages; simulation runs a scripted hunt with zero hardware | S |
| M1 | Headless capture engine | Engine spine + event bus + state store; radio-driver with passive + CSA-lure + quiet-assoc levers; pre-scan gating; verified capture acceptance; manifests | Real-hardware demo: roams, captures handshakes/PMKIDs on WPA2 **and** PMF/WPA3 targets, writes verified manifests; engine passes host tests with no surfaces attached | L |
| M2 | Reward loop | Crack-sync backends (wpa-sec + local potfile + manual import); skip-cracked/backoff/reverify targeting; L1 bandits + L2 genes wired to composite reward | End-to-end demo: capture → submit → crack (server or local) → reward → measurable strategy shift across epochs; pet XP accrues from cracks | L |
| M3 | Join & attack pipeline | Join-driver (supervisor, portal fallback); ARP discovery; scan/identify; brute-force actions (SSH/FTP/HTTP/SMB first) watchdog-wrapped; parent/child gating; loot taxonomy; exfil (armed) | Lab demo: autonomous join → discover → crack a service credential → exfil a file → report, unattended, with retry-delay respecting battery | L |
| M4 | Pet & personality | XP/mood/economy/kill-feed; template comment tier (v1); optional LLM tier behind arm; e-ink face service (driver-normalized); pause-reasons + duty cycling | 48h unattended pet demo: mood reacts to captures/cracks/battery; never silent offline; face renders on target e-ink HAT | M |
| M5 | Hardening & OSS release | Full arm/risk/dispatch enforcement; secrets hygiene audit; provisioning portal + presets; web/maintenance UI; docs (architecture, security-model, hardware, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT); NOTICE/NOTICE-audit; v0.1.0 | Security-model doc reviewed; all PROJECT_PLAN completion criteria met; public release candidate with quickstart + legal note | M |

**Parallelization note:** M1 and M3 can proceed in parallel once M0 lands
(shared catalog schema + dispatcher); M2 depends on M1 manifests; M4 depends
on M1+M2 events; M5 is continuous hardening that must not slip past any
milestone's exit criteria.

## 10. Open questions

- **~~Hardware class~~ — DECIDED (owner, 2026-12-30): Raspberry Pi Zero W**
  (pwnagotchi-compatible class; Zero 2 W accepted as drop-in). Recorded in
  ADR-0009; consequences (single-radio time-slicing §8.2, Zero W resource
  ceilings) folded into the plan.
- **~~Core language~~ — DECIDED (owner, 2026-12-30): Rust core + Python
  3.11+ for packages and plugins** (ADR-0009 accepted; plugin-host isolation,
  dual-toolchain CI, and ARMv6 cross-compile consequences folded into §6/§7
  and §9-M0).
- **Cracking backend v1 default:** recommendation = wpa-sec (primary,
  community-standard) + local potfile + manual import; pwncrack optional.
  *(confirmed by survey-pwnagotchi: jayofelony ships `wpa-sec.py` — SQLite
  upload state machine, potfile download, `.pcapng.cracked` sidecars, e-ink
  `show_pwd` — and a 96-line `pwncrack.py` hc22000-convert + potfile sync;
  wifikitty's crack-sync backends re-implement these flows clean-room per
  ADR-0008.)*
- **On-device LLM:** recommendation = template-only v1, LLM tier gated
  behind an arm and Pi-class hardware only (ADR-0005 L3 ladder).
- **Repo hygiene:** the working directory currently sits inside a parent
  git repo (`/Users/roy/dev`); wifikitty needs its **own** repository
  (`git init` here, or a subtree/submodule strategy) before M0 — tracked as
  an M0 task.
- **Legal framing:** deauth/association/cracking on networks you don't own —
  authorize via arms + scope lists at provisioning (wifi-sapper precedent);
  README + SECURITY.md carry the authorized-use note.

## 11. Carry-forward ledger (active)

> Maintained per owner directive 2026-12-31: deferred/outstanding items live
> here; update at every checkpoint; remove an item only when completed with
> evidence (the closing commit/PR or test run is the evidence).

| # | Item | Status | Closure evidence |
|---|------|--------|------------------|
| 1 | Pi Zero W dwc2 peripheral gadget does not enumerate (RNDIS); SD provisioned (trixie armhf, cloud-init user `pi`); device scripts **promoted into repo `tools/pi/`** (flash/bootfs/device-check + cloud-init user-data, paths parameterized via env vars, syntax-checked — done at the m5-release checkpoint so they survive the session temp dir). **UPDATE 2026-12-31 — root cause found + fixed, enumeration PROVEN host-side**: cmdline.txt lacked `modules-load=dwc2,g_ether` (the dwc2 overlay loads the controller only; the append lived solely in `post_flash.sh`, never in `fix_bootfs.sh`); `fix_bootfs.sh` is now self-contained for the full gadget stack (e6f320e), card re-provisioned, and macOS enumerates "Raspberry Pi USB Gadget" → RNDIS `en8` (100baseTX, RUNNING). Host side configured 2026-12-31 (`set_host_ip.sh` force-applies 10.0.0.1 to en8 — `networksetup -setmanual` alone persisted without applying, e132544) but the Pi side never configured `usb0` (cloud-init runcmd is once-per-instance; the first acceptance boot evidently ran against stock user-data). `userdata.yaml` hardened (usb0 wait loop, idempotent NM profile, every-boot oneshot, `WIKIFITY-PROVISIONED` boot-fs stamp for host-side verification) and gadget MACs pinned via kernel params + `g_ether.conf` mirror (pwnagotchi production precedent, references comparison 2026-12-31); re-flash ran clean 2026-12-31: `device_check.sh` connected in ~5 s (after fixing a zsh word-splitting bug in its probe loop — `$SSH …` never splits in zsh; now a function + BatchMode); device `usb0` UP 10.0.0.2/24 with pinned MAC 02:00:00:00:00:02, NM `usb0:connected:gadget`, sshd active, `/boot/firmware/WIKIFITY-PROVISIONED` stamp PROVISION-DONE | CLOSED 2026-12-31 — gadget enumerates, link routes, ssh works, provisioning reproducible from a bare flash | e6f320e + e132544 + 645a49b; live evidence 2026-12-31 (USB VID 0x2e8a, en8 active 10.0.0.1, ping 2/2 ~1 ms, device_check.sh pass) |
| 2 | ARMv6 release binary built + staged (`target/arm-unknown-linux-gnueabihf/release/wifikitty`); on-device deployment + smoke tests **done 2026-12-31**: `device_check.sh` shipped the binary to `/tmp/wifikitty` — `validate` rc=0 (catalog schema 0, 15 actions), `sim` rc=0, and the run is byte-identical host↔device (stdout: 38 JSONL events; stderr: `sim ok: manifest=3 cracked=2 xp=200` + `parity ok: cracked=3 loot=1 xp=450`) on kernel 6.18.65+rpt-rpi-v6 armv6l / trixie / Python 3.13.5 | CLOSED 2026-12-31 | device_check.sh live run 2026-12-31 (host↔device stream diffs clean) |
| 3 | Bjorn parity follow-up program (docs/bjorn-parity.md §3): radio M1, driver I/O, plugin host IPC. Radio-M1 host-side parity complete: RadioDriver seam + PMF-aware levers (5513d72), engine spine + state store (d59d9dd), verified acceptance + sidecars (4460da6), prescan gating w/ decaying blacklist + client-free PMKID escalation (0eb0c4a — pwnagotchi-zero pattern), headless capture engine w/ restart-durable loop + no-surfaces exit proof (e4e4d24; parity matrix rows 8/10 closed). Join-driver seam landed host-side (fbd742f; parity row 1 closed: supervisor + §8.6 portal fallback + JoinLedger fold + orchestrator join gate) and discovery connector seam landed (4641c9d; parity row 2 closed at connector level: ARP-first sweep + verified identify + new-host detection). Remaining: real monitor-driver I/O + device-side STA/portal/ARP bindings (pi-final-acceptance), plugin host IPC (M2/M3) | OPEN — m1–m3 phases | — |
| 4 | Contract/wiring test coverage for producer→consumer seams (§7 policy). Covered: catalog codegen→Rust ActionSpec + Python SDK (9396bb9); radio-driver→capture acceptance→manifests + no-false-positives + lever/gate + phase contracts (5513d72); engine events→reward/pet ledger + versioned state + audit-ring consumers (d59d9dd); manifests→sidecar-gated crack-sync→reward chain incl. durable persist/reload replay boundary (4460da6). prescan gate→lever→driver evidence→acceptance→blacklist feedback loop incl. no-signal-driver rejection path (0eb0c4a); capture engine→§8.8 artifacts headless (zero subscribers) + restart-resume (manifest/blacklist/state reload, cumulative audit tail) contract (e4e4d24); manifests→submit→real crack-sync backends (wpa-sec state machine vs fake HTTP server / potfile / manual import)→composite reward incl. PSK-on-manifest, backend provenance on events, fail-closed garbage handling, and cross-epoch no-double-count (5ea275c); targeting policy→engine loop: skip-cracked, never-captured backoff (persistent, capped, pacing levers; skip event names the holding layer over tactical blacklist decay), rotated-PSK reverify (rotation detection + fail-closed crack restore) with restart durability (5671e2d); L1 bandits + L2 genes→composite reward correction: crack-validated note_crack/credit_strategy/bounded note_negative corrections, gene crystallize→cross→mutate→prune over the crack signal (context = quality/PMF class), configurable RewardWeights contract-pinned against the example config, restart durability + corrupt fail-closed (5f350b7); full reward loop e2e: capture→submit→crack→reward→pet ledger + learning corrections in one host flow with ledger↔engine book reconciliation at epoch boundaries and the strategy shift pinned (c44b520 — `wifikitty reward` demo is the §9-M2 exit artifact); join-driver events→engine state: JoinSupervisor events → JoinLedger fold → orchestrator join gate → pipeline unblock, incl. blocked-epoch auditability and fail-closed default (fbd742f); identify/services→attack gating inputs: verified scan/probe output IS the dispatch port-condition gate input (matched admitted, mismatched denied, unverified fail-closed) + ARP sweep→orchestrator input bridge + NewHostDetected event (4641c9d); attack connector seam: watchdog-wrapped execution (budget = catalog timeout_s) + defense-in-depth input re-checks + the full identify→parent/child gating→attack-inputs→crack→exfil-child chain pinned (eab8cb9 + 35da100); engine loop→real I/O seams: `EngineIo` bundle (network view + `ServiceConnector` + `ExfilSource` + `LootStore` + `PowerState`) — connector-driven cracks through the watchdog runner, cap-enforced exfil, potfile credentials with a credential-free event spine (§8.6), battery-scaled retry + critical-sweep pause (`AttackSweepPaused`), taxonomy↔books agreement + report round-trip contract-pinned (`io_seams_feed_cracks_exfil_and_the_loot_taxonomy` + `battery_gates_the_attack_sweep`, c52a3be); the §9-M3 exit itself: `wifikitty lab` runs the acceptance unattended — autonomous join → connector-discovery bridged into the loop → watchdog-gated cracks → cap-enforced exfil → typed report, with a critical-battery sweep pause mid-run and a due-rescan epoch, every step a built-in self-check (41dd6a4); engine events→pet persona: PetPersona (§8.7) is a pure observer of the same spine — deterministic mood ladder + NeuroVulture 30 s hysteresis + coin economy with idle decay (ADR-0005: mood derived, never chosen); engine→pet seam contract pins coins↔XP-ladder mirroring, honest reward recency (skip-cracked rescan moves nothing), window-gated mood commits, `mood_changed` JSONL, and §8.8 `state/pet_state.json` durability incl. mid-hysteresis bookkeeping (1d98590); comment layer→pet/engine state: flavor-only contract — the §8.7 three-tier ladder (4e4bfa4) is state-neutral by construction and proven so (armed arbitrarily-worded LLM narration leaves pet mood/coins/state bit-identical; every decline path lands on the never-silent template floor); pet state→e-ink face rendering: pure deterministic pet-state→face projection behind the driver-normalized `EinkDriver` seam + `sim::FakeEinkSurface` — frame log byte-identical, broken panel fails closed, pause-reason line surfaces duty cycling (e075a30; parity row 12 display side closed at seam level); the §9-M4 exit itself: `wifikitty pet` runs the 48h unattended duty cycle host-side — mood commits the full ladder path exactly once (Content→Excited→Content→Bored→Sleeping→Bored), critical-battery sweep pauses audibly with the potfile pinned stable across the pause, 56 narrations all answered by the offline template floor (no model backends attached — never silent), faces render through the driver seam with pause-reason lines, mid-hysteresis reboot from durable state lands the commit exactly once; idle decay made idempotent (`days_decayed` ledger; 3cc1b77 — `idle_decay_is_idempotent_across_ticks`); dispatch enforcement durability + risk-tier contract (098039f — m5-enforcement audit): DispatchState serde-typed + versioned `state/dispatch_state.json` (fail-closed), both engines persist/reload it, `daily_budget_enforcement_survives_restart` + `failed_cooldown_survives_restart` + capture-side durability contracts pin that a reboot never resets the daily transmit budget or short-circuits a cooldown, and high-risk⇒arm_required is enforced at all three layers (codegen build-time, catalog.rs validate load-time, SDK loader mirror) with Rust drift + Python rejection tests; secrets-hygiene contracts (b4f509e — m5-secrets audit): content hygiene verified across every surface (typed credential-free event spine, redaction-on-write audit ring, host+service-only run reports, service credentials confined to the potfile, WPA PSKs confined to the manifest row, no secrets in docs/git history) and the sensitive books made owner-only on disk — `potfile_is_owner_only` + `manifest_with_psk_is_owner_only` pin file-0600/dir-0700 via the `state_store::make_private` policy at every sensitive write site (dead `potfile_path` trap accessor removed); provisioning seams (m5-portal-ui): the §8.6 book round-trips versioned + owner-only with first-boot `Ok(None)` and corrupt/unknown-version/invalid fail-closed (`provision_book_roundtrip_and_fail_closed`, 9f34d20), the arm vocabulary is drift-pinned BOTH ways against the generated catalog (`known_arms_cover_the_catalog`), the book drives the join supervisor SSID-only — saved networks suppress the first-boot portal, an empty book raises it audibly (`provisioned_book_drives_first_boot_join`, a22d3fc) — and feeds the dispatch gate default-off (`provisioned_arms_feed_the_dispatch_gate`); typed policy overrides reach consumers byte-for-byte with a behavior-level economy proof (`policy_overrides_reach_consumers` — the config/README.md M5 promise); the identity-only webhook projection is pinned against notify-worthy vs internal event kinds and its serialization to exactly three keys (`webhook_payload_is_identity_only`); the portal→book fold fails closed on unknown presets and survives the owner-only store (`portal_submission_folds_into_a_valid_book`), the portal page + status doc/page are proven secret-free by rendering from SSID/flag inputs only (`portal_page_is_identity_only`, `status_doc_never_echoes_secrets`, 2309324), and the maintenance-UI status projection fails closed on corrupt books with a capped redacted audit tail (`status_collection_fails_closed_on_corrupt_books`); the §9-M5 portal exit itself: `wifikitty provision` runs first-boot portal → owner-only submission fold/reload → saved-book STA join → identity-only webhook + status surfaces as built-in self-checks. Remaining: device-side service-connector/exfil/e-ink-HAT I/O bindings (pi acceptance); plugin SDK↔plugin host dispatch; device-side HttpTransport binding for wpa-sec (real TLS client — pi-final-acceptance/M5); orchestrator *books* resume (item 6) | OPEN — every milestone phase | — |
| 5 | Old SHA-256 `.git` backup + SHA-1 mirror in session temp dirs | OPEN — delete after owner confirms (remote + local authoritative at d089fd9) | — |
| 6 | Orchestrator *books* resume: the attack loop's cracked set/XP/loot/findings/identified/last_scan are per-run (persistence covers the dispatch enforcement book + the EngineState observability snapshot — 098039f); the device daemon needs full books resume for real attack-loop durability across restarts (the capture engine already resumes fully via `CaptureEngine::load`) | OPEN — pi-final-acceptance / device daemon (surfaced by the m5-enforcement audit) | — |
| 7 | M5 secrets-audit constraints binding future work (b4f509e): webhooks stay identity-only (§8.6 — the payload structurally cannot carry a credential); the provisioning portal stores wifi/crack-backend creds owner-only via `state_store::make_private` (0600/0700); any new sensitive §8.8 book applies the same policy at its write site | CLOSED — m5-portal-ui satisfied every binding: the provisioning book is versioned + owner-only with fail-closed load (`provision_book_roundtrip_and_fail_closed`, 9f34d20; live 0600/0700 re-checked by the `provision` demo, 2309324), and `WebhookPayload` is a three-identity-key type pinned structurally identity-only against the event vocabulary (`webhook_payload_is_identity_only`, a22d3fc). The standing rule for future secret-bearing writers lives in code: `state_store::make_private` at the write site | 9f34d20 + a22d3fc + 2309324 |