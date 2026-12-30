# Reference Survey: Pet / RL / Agent Tier Repos

Survey date: 2026-12-30. Repos: Sablina-Tamagotchi-ESP32, NeuroVulture, kestrel,
pwnagotchi-zero, pwnhyve (shallow clones under `references/`).

## 1. Sablina-Tamagotchi-ESP32

**Purpose/state:** ESP32-S3 keychain "Tamagotchi with teeth": virtual pet +
Wi-Fi security auditor. Very active; three firmware variants: Arduino monolith
(`SablinaTamagotchi_2.0/SablinaTamagotchi_2.0.ino`, 7.4k lines), ESP-IDF
variant with on-device LLM + ReAct agent (`SablinaTamagotchi_2.0_idf/main/`),
browser simulator (`simulator/`).

**Architecture:** Arduino variant is one giant `loop()` in the `.ino`;
ESP-IDF variant has a real agent loop in `main/app_main.c` (`agent_task()`):
**OBSERVE → THINK (LLM flavor text) → DECIDE (deterministic thresholds) →
ACT**, dispatching to 9 tools defined in `main/agent_tools.h`
(`TOOL_FEED_PET`, `TOOL_HUNT_WIFI`, `TOOL_DEAUTH_TARGET`, `TOOL_BEACON_SPAM`,
`TOOL_PEER_INTERACT`, …). Key design (stated at top of `agent_tools.h`):
*the LLM writes the thought/personality; `agent_decide_tool()` picks the
action from hard state thresholds — "keeps decisions reliable while the LLM
provides charm."*

**Pet layer:** Stats Hun/Fat/Cle/Exp (`.ino:728`); `Exp` accrues from uptime
(`.ino:994`). `llm_personality.h` has an 8-value `PetMood` enum, tunable
traits (playfulness/grumpiness/sociability/gluttony), and a **three-tier
personality engine**: online OpenAI-compatible REST → on-device
"sablina3M/0.8M" LLM (`internal_llm_bridge.c`, `llama.h`) → template
"offline autonomous thoughts" so the pet feels alive with no WiFi. Events
(`eat`, `under_attack`, `found_vuln`, `owner_home/away`) call
`g_llm.reactToEvent()`. Wi-Fi captures earn **coins** ("WiFi Food": +N coins
per scan/deauth/beacon, `app_main.c:480-522`) which feed the pet economy.
Lifecycle: egg hatching, sickness, death/revival (`.ino:5606`), plus a BLE
**bond system** with 4 affinity stages NEW→FRIEND→ALLY→BESTIE and gift
mechanics (README §"Social Memory & Bond System").

**Wi-Fi specifics:** `wifi_audit.h` — ESP32 promiscuous monitor w/ channel
hop, PMKID extraction from beacons, 4-way EAPOL bitmask capture, deauth
injection, per-AP `huntScore` (reward +3·gains, −1 miss, clamped −50..300;
`wifi_audit.h:328-351`) driving auto-targeting. **No CSA/PMF handling** —
plain deauth bursts only, so WPA3/PMF targets fail silently. Telegram bridge
(`telegram_bot.h`) pushes hc22000 handshakes to crack on PC and offers an LLM
"which AP is the best target?" prompt.

**License:** GPL-2.0.

**Weaknesses:** 7.4k-line `.ino` god-file with duplicated logic
(`.ino` vs `SablinaTamagotchi_2.0_idf`); no cracking feedback loop (handshakes
shipped off-device, results never return); no PMF awareness; ESP32 monitor
mode drops channels/frames.

**Borrowable:** (1) **LLM-as-charm, thresholds-as-decisions** hybrid agent
(`agent_tools.h`); (2) offline template personality fallback tier
(`llm_personality.h:tick()`); (3) per-AP `huntScore` reward memory
(`wifi_audit.h`); (4) deauth-under-attack defensive watchdog
(`wifi_audit.h:141-152`, `.ino:5506`); (5) coin economy linking captures to
pet needs; (6) bond/affinity persistence in NVS for cross-reboot memory.

## 2. NeuroVulture

**Purpose/state:** Pi Zero 2W "samurai astronaut": RL-tuned hcxdumptool
handshake hunting + Bjorn-style dashboard + local TinyLlama. Mature, tested
(`tests/test_brain.py`, `test_genes.py`), offline-installable (`install.sh`,
bundled wheels/GGUF in `wheels/`).

**Architecture:** `neurovulture/__main__.py` + `state_machine.py` orchestrate
subsystems via a `SharedData` bus + `EventBus`. The hunt cycle: Strategize →
Scan (`iw dev scan`, `wifi/scanner.py`) → RL select → Override → hcxdumptool
capture (`wifi/capturer.py`) → validate with `hcxpcapngtool` parsing
pmkid/EAPOL counts (`wifi/handshake.py:36-91`) → reward → learn → evolve →
persist.

**Learning layers (three stacked):**
- **Bandit RL** (`brain/agent.py`): `ContextualBanditAgent`, numpy-only,
  ~5MB RAM, linear feature→param-adjustment model with UCB stats, tuning
  **13 capture parameters** (`brain/parameters.py`). Optional A2C via
  stable-baselines3.
- **Reward** (`brain/reward.py`): composite
  `R = handshakes + activity + coverage + discovery − blindness − missed −
  inactivity − boredom`, weights in `config/reward_weights.yaml`, clipped
  [−1,1]. **Note: reward is epoch-level capture telemetry only — no cracking
  signal.**
- **Gene evolution** (`genes/`): successful parameter sets "crystallize" into
  genes with confidence scores when reward > 0.5 (`genes/orchestrator.py:115`);
  selection uses **UCB1 × cosine similarity to environment context**
  (`genes/strategy.py:select_gene`); every 10 epochs top genes are crossed
  (rate 0.7) / mutated (0.1) / pruned.
- **Strategic LLM** (`picoclaw/strategic_brain.py`): time-of-day policies
  (passive at night, aggressive by day), reward-trend adaptation, **JSONL
  cross-session location memory** (`_remember`/`_load_memory`, lines 36-165).

**Pet layer:** 10-emotion `EmotionEngine` (`personality/emotions.py`) with 30s
**hysteresis** to prevent flip-flopping, driven from shared state (APs,
handshakes, reward, time-since-last-capture); 7-state machine; mascot images
swap per emotion; TinyLlama 1.1B via `llama-server` subprocess
(`llm/engine.py`, mmap, ~30MB active) generates samurai comments with 60+
template fallbacks (`llm/commentator.py`).

**Wi-Fi specifics:** hcxdumptool/hcxpcapngtool pipeline; `deauth_cooldown` is
a tunable param; **no CSA/PMF handling found**.

**License:** README claims "MIT" but **no LICENSE file in repo** — ambiguous,
treat carefully.

**Weaknesses:** reward never sees cracked results; gene system and bandit can
fight over control; subprocess llama-server is heavy for a Zero 2W; emotion
engine reads reward history it can't attribute causally.

**Borrowable:** (1) **crystallize→cross→mutate→prune gene loop** with
confidence + context-cosine selection (`genes/strategy.py`); (2) YAML-weighted
composite reward with boredom/penalty terms (`brain/reward.py`,
`config/reward_weights.yaml`); (3) JSONL location-aware strategy memory
(`picoclaw/strategic_brain.py`); (4) emotion hysteresis + event bus decoupling
personality from learning (`personality/emotions.py`, `shared_data.py`);
(5) two-tier LLM (local model + template fallback) with graceful degradation.

## 3. Kestrel

**Purpose/state:** "Next-gen pwnagotchi" Pi 5 (Zero 2W supported) appliance
image, from the aluminum-ice/pwnagotchi maintainer. Repo is the build system
(Packer+Ansible, `builder/`); the core lives at
`builder/extra/files/kestrel_pi/kestrel_pi/`, plugins at
`builder/extra/files/plugins/`. Very well engineered: extensive tests
(`kestrel_pi/tests/test_agent_*.py`), docs
(`docs/developer/agent-interface.md`).

**Architecture:** Separate processes — plugin daemon (`daemon.py`,
`plugins.py`, `dispatch.py` with non-blocking off-loop dispatch, typed events,
capability/permission declarations, dependency ordering, hook-API versioning),
capture launcher (`capture.py`, supervising **AngryOxide** over in-kernel
nl80211 on a **dedicated USB adapter** so built-in WiFi stays free), agent
(`agent/controller.py`), and mobile-first web dashboard (`web.py`). Watchdog
benches stuck plugins.

**Learning agent:** `agent/spec.py` is a **versioned, adapter-independent env
contract**: fixed-size obs vector, flattened Discrete over postures
(`sweep-band/lock-subset/pin-channel/autohunt`) × dwell buckets × transmit
mode; `SPEC_VERSION` bump ⇒ old models fall back to scripted baseline.
Algorithms swappable by config (`agent/policies.py`: RecurrentPPO default,
PPO/DQN/QR-DQN; `BaselinePolicy` vs `LearnedPolicy`). Crucially, the agent
**never touches the radio** — it writes `scan-override.json` and the capture
launcher relaunches AngryOxide pinned to that plan
(`agent/controller.py` docstring). **Quality-aware promotion**: candidate
models must beat the active model by `promotion_margin: 0.10`
(`controller.py:97-102`); `agent/explore.py` forces ε-style exploration of
least-tried actions so the reward model stays informed. Heavy torch stack
isolated in its own process so OOM can't kill the daemon.

**Cracking loop:** `plugins/wpa-sec.py` — opt-in uploader that repackages
hashlines via `hcxhash2cap`, uploads to wpa-sec, and **downloads cracked
results into a local potfile** (`<store>/cracked/wpa-sec.potfile`);
`recovered.py` tracks recovered networks by BSSID; `plugins/map.py` renders
green-lock (recovered) vs gray markers on an OSM map. This is the closest
existing thing to wifikitty's reward loop — but results are display-only,
**not fed back into the agent's reward**.

**Pet layer:** e-ink faces via shared plugin library
`plugins/_lib_eink_face.py`: faces+voices, a **MoodTracker "mood ladder" that
picks a face from live device and learning-agent state**, MobilityTracker from
GPS. Consent-first (nothing transmits until enabled).

**License:** GPL-3.0.

**Weaknesses:** heavyweight (torch, 8.4GB image build) — wrong shape for
battery/ESP32-class hardware; cracking results don't feed the reward;
complexity overhead is high for a solo project.

**Borrowable:** (1) **decouple "decider" from "radio driver" via an override
file** (`agent/controller.py`) — perfect for a watchdogged, crash-isolated
design; (2) versioned spec + model promotion gate + fallback baseline
(`agent/spec.py`, `controller.py`); (3) isolated exploration with logged
propensities (`agent/explore.py`); (4) wpa-sec potfile as cracking-reward
source (`plugins/wpa-sec.py`); (5) recovered-vs-uncaptured state as visible
pet feedback (`plugins/map.py`, `recovered.py`); (6) plugin
capability/permission declarations and hook versioning (`plugins.py`,
`declarations.py`); (7) mood-ladder face selection from learning state
(`_lib_eink_face.py`).

## 4. Pwnagotchi-Zero

**Purpose/state:** Android (rooted) reimplementation; v1.7 battle-tested.
Tiny: `app/src/main/java/com/pwnagotchi/app/` (PwngService 590L, PwngBrain
461L, MonitorManager 261L) + C tools in `deauth/`. Native Qualcomm monitor
mode via firmware-reload trick — no external hardware.

**Architecture:** Foreground service state machine (`PwngService.java`):
PHASE_OBSERVE (passive scan) → PRESCAN (5s client-activity check; empty APs
blacklisted 10 cycles, ~line 345) → `sniff_deauth` attack → passive EAPOL
sniff via tcpdump `wlan addr3` filter, post-verified by EAPOL count ("no
false positives"). Channel hopping 1/6/11. Notification RESTART button;
START_STICKY self-revival.

**Brain:** **Thompson Sampling** Bayesian bandit per AP (`PwngBrain.java:124-173`):
Beta(α=successes+1, β=failures+1), gamma-sample comparison to pick targets;
sampling blended with hand-crafted priors (5GHz penalty, 2.4GHz bonus, SSID
bonus, `DIRECT-` exclusion, −85dBm cutoff) and persisted across sessions.

**Wi-Fi specifics — the CSA trick (best in survey):** `deauth/beacon_flood.c`
builds a **beacon spoofed from the AP's MAC with SSID + DSSS Param Set (tag 3)
+ CSA IE (tag 37, "switch to channel X")**, alternating deauth-on-AP-channel +
CSA-beacon (~2000 frames/burst, 200ms) so PMF-protected clients *voluntarily*
reconnect on a channel the sniffer watches, forcing EAPOL.
`PwngService.java:374-382` orchestrates:
`monitor.deauthBurst(bssid, apFreq, csaFreq, 20)`. Skips SAE/WPA3 targets —
CSA lure + passive EAPOL is the workaround, no association needed.

**License:** MIT.

**Weaknesses:** no personality/pet layer at all (status emoji only);
hand-rolled raw 802.11 frame construction is fragile; Java+C+shell hybrid is
hard to extend; bandit state is per-AP only (no strategy evolution).

**Borrowable:** (1) **CSA-spoofed beacon deauth to defeat PMF/802.11w**
(`deauth/beacon_flood.c:153-232`) — essential for wifikitty's WPA3-era
capture; (2) per-target Thompson Sampling with persistence
(`PwngBrain.java:124-173`); (3) pre-scan client check + blacklist with decaying
expiry (`PwngService.java:245,334-350`) — big battery/time saver;
(4) verified-by-EAPOL-count capture acceptance; (5) clean-target filters
(skip Wi-Fi Direct/hotspots).

## 5. Pwnhyve

**Purpose/state:** P4wnP1/Flipper-inspired Pi USB-gadget appliance (multi-tool:
HID, BadUSB, sub-GHz, Bluetooth, WiFi). Self-described rough ("TODO: clean
this", `main.py:4`); hobby maturity.

**Architecture:** `main.py` sets up USB gadget, display driver
(`core/displayDrivers/` via `pwnhyveScreenLoader`), menu loader, then a
`while 1` button-driven menu loop. Plugin system in `core/plugin.py`:
`BasePwnhyvePlugin`/`BasePwnhyveScreen` classes + `pwnhyvePluginLoader` that
`importlib`-loads any plugin folder; plugins are chosen interactively from the
screen — **no autonomous loop, no learning**.

**Wi-Fi specifics:** `plugins/WiFi/wifi.py` wraps **bettercap**
(`core/bettercap/bettercap.py`): scan → pick AP → `cli.associate(ap,
throttle=5)` (**association-based capture**, line 228) → deauth bursts at AP
and a randomly chosen client (`deauthMaxTries=3`, tracked in a `deauthed` dict
to avoid repeats) → handshake check → save to `/home/pwnagotchi/handshakes`.
Uses scapy for RandMAC beacon flooding. `plugins/WiFi/hammer.py`:
credential/troll attacks (Captive Portal, Evil Twin, SMB redirect) — Bjorn-ish
flavor but manual.

**Pet layer:** only static Kaomoji faces (`wifi.py:24-33`, stolen from
pwnagotchi.ai) that change on events ("assoc", "attacking", "missed"). No
XP/mood evolution.

**License:** MIT.

**Weaknesses:** global-state spaghetti (`class vars`), `os.system` everywhere,
string-matched plugin loading (`if ".py" in item and driver in item` —
`core/plugin.py:31`), no de-dupe of already-pwned APs across sessions, no
learning.

**Borrowable:** (1) **bettercap-session association-based handshake capture**
as a complement to passive/CSA (`plugins/WiFi/wifi.py:224-248`); (2)
trivially-extensible folder-per-plugin layout (`plugins/WiFi/`,
`plugins/Games/`); (3) event-driven face swapping as the minimal personality
hook; (4) its Bjorn-style attack menu (`hammer.py`) as a catalog of post-join
service attacks to port.

## Cross-cutting: AI tiers for a buttonless battery device

| Tier | Example | Fit |
|---|---|---|
| Rule/threshold orchestrator | Sablina `agent_decide_tool()` | **Core.** Deterministic, free, testable. wifikitty's action selection (hunt vs. rest vs. associate vs. upload) must be threshold-based. |
| Bandit (UCB/Thompson) | pwnagotchi-zero `PwngBrain`, NeuroVulture `ContextualBanditAgent` | **Best learning tier.** Tiny RAM (KB), online-updatable, natural reward semantics (cracked-or-not per AP = success/failure counts). Adopt Thompson per-AP + a strategy-level bandit. |
| Gene evolution | NeuroVulture `genes/` | **Second tier, cheap.** A JSONL gene store (params + confidence + context) crossed/mutated offline adds "evolution" narrative and long-horizon adaptation without any ML runtime. |
| On-device LLM | NeuroVulture TinyLlama (Pi), Sablina 0.8–3M (ESP32) | Personality only. Feasible on a Pi Zero 2W-class board; on anything smaller use Sablina's **template-fallback tier** and reserve LLM for when a network/charger is available. Never let it choose actions. |
| Offloaded LLM agent | Sablina OpenAI-compat path, NeuroVulture picoclaw, Telegram LLM prompts | Nice-to-have "strategic brain" when WiFi is up; must degrade gracefully (Sablina's online→on-device→offline ladder is the model). |

**Recommended stack for wifikitty:** Sablina's reliable-decisions/charming-LLM
split + pwnagotchi-zero's Thompson Sampling with CSA-spoof capture +
NeuroVulture's gene evolution and emotion hysteresis + Kestrel's process
isolation, spec-versioned reward contract, and wpa-sec potfile — wired so
**cracked results are the reward signal** (the gap all five repos leave open:
Kestrel collects cracks but doesn't feed them back; the others never see
them).