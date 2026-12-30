# Reference Survey: Bjorn Cluster (post-join attacking)

Survey date: 2026-12-30. Repos: Bjorn, Ragnar, cyd_loki (shallow clones under
`references/`).

## 1. Bjorn (`references/Bjorn`) — infinition/Bjorn

**Purpose/state:** Raspberry Pi + Waveshare e-ink "Tamagotchi" that joins a
Wi-Fi network, scans the subnet, brute-forces services (SSH/SMB/FTP/RDP/Telnet/
SQL), steals files, and shows loot on the e-ink panel. MIT license (`LICENSE`,
SPDX: MIT, © 2024 infinition). Last commit 2026-05-04; status badge
"Development" (`README.md`). Modest codebase (~3k lines core + actions).

**Architecture:** Entry `Bjorn.py` — a `Bjorn` class waits for Wi-Fi (via
`nmcli`, `Bjorn.py:98-102`), then spawns an `Orchestrator` thread
(`Bjorn.py:66-81`). Threads: display (`display.py`), web (`webapp.py`, plain
`http.server` with gzip), orchestrator, all coordinated through a global
`SharedData` singleton (`init_shared.py` + `shared.py`, 685 lines) holding
config, paths, CSV read/write. The loop is **not** a state machine:
`orchestrator.py:246-379` runs scan → iterate actions → retry-delay logic →
IDLE sleep. Actions are loaded dynamically from `config/shared_config.json`-
style JSON (`actions_file`) via `importlib`, each module exporting convention
attributes `b_class/b_module/b_port/b_parent` (see
`actions/ssh_connector.py:20-25`); parent/child chains (bruteforce →
steal_files) are encoded in `b_parent` (`orchestrator.py:96-110`,
`config/actions.json` in Ragnar shows the pattern). Per-target status is
stored in a CSV as `success_<timestamp>`/`failed_<timestamp>` strings
(`orchestrator.py:169-174`), with retry-delay gating (`_should_retry`-style
logic at lines 138-163). Results go to
`data/output/{scan_results, crackedpwd, data_stolen, vulnerabilities}`.

**Notable handling:** Join only via already-configured NetworkManager profile
— **no monitor mode, no handshake capture anywhere** (grep confirms zero
pmkid/handshake code). Scanning = `nmap` Python wrapper (`actions/scanning.py`).
EPD abstraction: `epd_helper.py` dynamically imports
`resources.waveshare_epd.<epd_type>` and normalizes full/partial update APIs
across panel variants — clean. Web UI: static HTML pages (`web/index.html`,
`loot.html`, `network.html`, `credentials.html`) served by stdlib HTTP with
config/credentials endpoints in `utils.py`.

**Weaknesses to avoid:**
- CSV-as-database with stringly-typed status fields; timestamp parsing is
  fragile (`split('_')[1]` gymnastics, `orchestrator.py:144-163`).
- Massive copy-paste: `process_alive_ips()` duplicates the inline loops in
  `run()` (`orchestrator.py:84-124` vs `260-293`); retry logic duplicated 3×.
- `Semaphore(10)` guards are useless — execution is serial anyway; threads add
  risk, not throughput.
- Global mutable `shared_data` singleton; display and orchestrator race on it.
- No action timeouts, no crash isolation (one hang stalls everything),
  blocking `nmcli` subprocess polling.
- Config key typo `"web_increment "` (trailing space) in
  `config/shared_config.json` — silent failure mode.

**Borrowable patterns:**
1. **Declarative action registry**: JSON file mapping module/class/port/parent
   (`orchestrator.py:44-82`) — trivially lets wifikitty add capture/attack
   actions without touching core.
2. **Parent/child action gating** (bruteforce success → file-steal child;
   `config/actions.json` in Ragnar) — maps directly to "join → scan → crack →
   exfiltrate" pipeline.
3. **Retry-delay bookkeeping per (host, action)** — even if reimplemented as
   typed JSON/SQLite, the "don't re-brute-force for N seconds" concept is
   essential for battery life.
4. **EPDHelper driver-normalization layer** (`epd_helper.py`) — one import
   path per panel model, normalized partial/full update API.
5. **Contextual random comments** (`comment.py`, `Commentaireia`) — cheap pet
   personality driven by orchestrator status; no LLM needed.
6. **Loot directory taxonomy** (`data/output/crackedpwd|data_stolen|...`) and
   CSV-per-category result files — easy to mirror and easy for a web UI to
   render.

## 2. Ragnar (`references/Ragnar`) — PierreGode/Ragnar

**Purpose/state:** The most mature: a Bjorn fork exploded into a full
network-security suite (Wi-Fi manager, SDR, BLE, Zigbee, Meshtastic,
wardriving, compliance, AI services, SaaS-style web UI). Actively developed
(last commit 2026-12-30, PR #1196 merged). **License is dual** (`LICENSE`):
Part A MIT for Bjorn-derived code, **Part B supplemental terms for Ragnar
code — non-commercial only, attribution required, no paid resale**
(SPRDX: MIT AND custom-notice). Treat Part B code as inspiration only, not
copy-paste for an open-source product.

**Architecture:** Same skeleton as Bjorn (`Ragnar.py` entry, orchestrator
thread, display thread) but hardened: `orchestrator.py` (1,170 lines) adds
config-attribute verification (`_verify_config_attributes:70`), a unified
`_should_retry:91`, `_update_action_status:154`, **per-action execution with
timeout via worker thread** (`_execute_with_timeout:171`), explicit PHASE
1/2/3 pipeline in `run()` (ARP+port scan → vuln scan → attacks,
`orchestrator.py:846+`), pause reasons (wardriving/OS update pause the scan
loop, `:830-845`), multi-interface scan-job abstraction
(`_execute_network_scans:401`), and known-IP tracking to detect new hosts.
Web is Flask+SocketIO (`webapp_modern.py`, 33k lines — one giant module).
`headlessRagnar.py` shows a clean headless entrypoint pattern with
`RAGNAR_HEADLESS=1` env guard *before* importing display code, so EPD init
(which drives SPI/GPIO) is skipped — directly relevant to wifikitty's
buttonless/headless story.

**Wi-Fi handling (key difference):** `wifi_manager.py` (3,744 lines) is a real
connection supervisor: named-connection tracking by UUID (fixes nmcli name
ambiguity, header comment `:33-45`), retry budget (`max_connection_attempts`,
timeouts `:123-124`), and **fallback to AP/captive-portal mode** when the
target network can't be reached (`ap_mode_timeout`,
`_handle_ap_mode_monitoring`, `web/captive_portal.html`), then auto-return to
station mode when a known network reappears. Still no monitor-mode handshake
capture — it's a post-join attacker only.

**Weaknesses:** sprawl/feature-creep (200+ modules, 33k-line webapp), dual
non-commercial license, subprocess-heavy nmcli parsing with escaping edge
cases (`_parse_nmcli_terse_line:415`), global-singleton coupling inherited
from Bjorn, CSV storage retained.

**Borrowable patterns:**
1. **`_execute_with_timeout` pattern** (`orchestrator.py:171-210`) — every
   action gets a watchdog thread; kills the Bjorn stall problem.
2. **Wi-Fi supervisor with AP-mode fallback** (`wifi_manager.py`) — for
   wifikitty: if the join fails N times, boot a config AP/portal, then
   auto-rejoin. Great for a buttonless device with no screen input.
3. **Headless guard-before-import** (`headlessRagnar.py:18-24`) — display init
   must be conditional and late; wifikitty should make e-ink rendering a
   pluggable service.
4. **Pause-reason concept** (`_pause_reason`, `orchestrator.py:830`) — scans
   pause during other high-priority activity; wifikitty needs analogous gating
   (low battery, charging, crack-loop pending).
5. **New-host detection via known-IP set** (`orchestrator.py` PHASE tracking)
   — event-driven re-attack instead of rescan-everything.
6. **Config verification at load** (`_verify_config_attributes`) — fail fast
   on malformed config.

## 3. cyd_loki (`references/cyd_loki`) — brAinphreAk/Loki CYD

**Purpose/state:** The closest conceptual twin: an **ESP32 "Cheap Yellow
Display" autonomous recon pet** — scans, identifies, brute-forces, steals
files, all wrapped in a Tamagotchi UI. MIT (`LICENSE`, SPDX: MIT, © 2026).
Single squashed commit history visible; last activity 2026-04-23 ("File steal
module, modular attack pipeline, NTP timestamps, SD bus mutex").
PlatformIO/Arduino (`platformio.ini`, esp32dev, TFT_eSPI). ~5k lines of real
code + big C-array assets. Excellent `ARCHITECTURE.md`.

**Architecture:** Two-core split (`ARCHITECTURE.md`, `src/loki-cyd.ino:1-6`):
**Core 0** = FreeRTOS recon task (`xTaskCreatePinnedToCore(autoModeTask, ...,
32768, ..., 0)`, `loki_recon.cpp:1570`) running a linear pipeline
`runAutoMode()` (`loki_recon.cpp:1400`): connectWiFi → discoverHosts (ARP-
table based, `sendArpRequest`/`isHostInArpTable`, ~3.5 s per /24) →
scanHostPorts → identifyServices → attackSSH/FTP/Telnet/HTTP/MySQL/SMB/RDP →
stealFiles (only on STATUS_CRACKED) → save. **Core 1** = UI + touch + web.
Modules are namespace-singletons (`LokiRecon`, `LokiPet`, `LokiScoreManager`,
`LokiStorage`, `LokiSteal`, `LokiUI`, `LokiWeb`) with clean header contracts.
State is enum-driven: `LokiScanPhase`, `LokiDeviceStatus`
(FOUND→SCANNING→TESTING→CRACKED/OPEN/LOCKED),
`LokiDevice.attackPhase/attackPortIdx` **for resume** (`loki_types.h:28-77`).
Per-device open ports are a **bitmask**; cracked ports a separate bitmask —
very compact.

**Pet/reward loop:** `loki_score.cpp` — XP awarded per event
(`addHostFound +10, addPortFound +2, addServiceCracked +100, addFileStolen
+50, addVulnFound +25`, `loki_score.cpp:50-55`), persisted to **NVS**
(`Preferences`, survives reboot), and `LokiMood` enum
(IDLE/SCANNING/ATTACKING/CRACKED/STEALING/SLEEPING/HAPPY/BORED,
`loki_types.h:49-58`) drives sprite animation state (`loki_pet.cpp:235-256`).
Kill feed = themed, color-coded, NTP-timestamped log lines (`LokiKillLine`,
`LokiPet::addKillLine`).

**Storage/exfil:** SPIFFS for creds/hosts/log downloadable from web UI
(`loki_storage.h`), SD card for stolen files at `/loki/stolen/<ip>/` and a
final `report.txt` (`loki_recon.cpp:1500-1535`). Wordlist = built-in + SD
`/loki/creds.txt` user/pass pairs (`loki_recon.cpp:208-242`). Web UI is a
tiny embedded `WebServer` with inline single-page HTML, tabbed
dashboard/hosts/loot/attacks, per-step attack buttons and JSON download
endpoints (`loki_web.cpp:97-144`). Notable engineering: **SD bus mutex** —
sprite reads on Core 1 and recon/SD contention managed explicitly; wordlist
pre-loaded on Core 1 to avoid SPI conflicts (`loki_recon.cpp:1407,1567`); NTP
sync for timestamps (`loki-cyd.ino:246`).

**Weaknesses:** `runAutoMode()` has **hardcoded TEST MODE — attacks a single
fixed IP 10.0.0.4** instead of discovered hosts (`loki_recon.cpp:1417-1431`)
— a shipping blocker and a cautionary tale about feature-flag hygiene. No
battery/power management code at all (grep: no ADC/battery). `suggestMood()`
is trivial (any crack → permanent MOOD_HAPPY, `loki_score.cpp:64-68`) — no
decay/hunger loop. Fixed-size arrays (64 creds, 9 ports). No L2/monitor mode
either — STA only (`WiFi.mode(WIFI_STA)`, `loki_recon.cpp:395`). Per-
credential blocking connects with 3 s timeouts make brute force slow.

**Borrowable patterns:**
1. **The whole pet-reward loop**: event→XP→NVS persistence→mood→sprite
   (`loki_score.cpp`, `loki_pet.cpp`) — this is literally wifikitty's
   "cracking reward feedback" and can be ported nearly verbatim in design.
2. **Dual-core / task-pinning isolation** (`loki-cyd.ino`,
   `loki_recon.cpp:1570`) — heavy work off the UI core; on wifikitty's target
   hardware, analogize with worker process/thread + render service.
3. **ARP-table host discovery instead of ICMP ping** (`ARCHITECTURE.md`
   Phase 1) — fast, firewall-proof; great default for the join-then-scan
   phase.
4. **Bitmask openPorts/crackedPorts + attackPhase/attackPortIdx resume fields**
   (`loki_types.h:64-77`) — compact per-host state enabling crash-safe
   resumable attacks.
5. **Phase/status enums as the pipeline contract** (`LokiScanPhase`,
   `LokiDeviceStatus`) — a typed state machine, unlike Bjorn's string CSV
   statuses.
6. **Themed kill feed with timestamps** (`loki_pet.h`, `LokiKillLine`) — the
   UX glue between headless attacking and a visible "pet doing things."
7. **Embedded web UI pattern for constrained devices**: inline HTML, JSON
   download endpoints, manual per-phase attack triggers for debugging
   (`loki_web.cpp`) — useful as wifikitty's fallback/config UI.

## Cross-repo gap for wifikitty

None of the three does pwnagotchi-style L2 handshake/PMKID capture — all are
managed-mode, post-join attackers. wifikitty must supply that layer itself;
the best integration seams are Bjorn/Ragnar's declarative action registry +
timeout wrapper for the capture module, and cyd_loki's score/mood system as
the reward sink for cracked handshakes.