# Reference Survey: pwnagotchi Ecosystem (capture + crack loop + brain offload)

Survey date: 2026-12-30. Repos: jayofelony/pwnagotchi, AlienMajik/
pwnagotchi_plugins (probenpwn.py), wsvdmeer/pwn-companion.

> **Main-session verification:** findings below were cross-checked against
> direct reads of `pwnagotchi/plugins/default/wpa-sec.py` (373 L),
> `pwnagotchi/plugins/__init__.py` (268 L), `probenpwn.py` (2457 L, function
> map), `pwnagotchi/plugins/default/pwncrack.py` (96 L), and pwn-companion
> `ARCHITECTURE.md` + `pwn-companion.py` (3086 L). All consistent. Default
> plugin set confirmed: auto_backup, auto-update, bt-tether, example,
> fix_services, gpio_buttons, gps, grid, logtail, memtemp, ohcapi, pisugarx,
> pwncrack, session-stats, switcher, ups_lite, webcfg, webgpsmap, wigle,
> wittypi, wpa-sec.

## 1. pwnagotchi (jayofelony fork)

**Purpose/state:** Actively maintained Pi-based Wi-Fi handshake collector
with e-ink pet UI. License: **GPL-3.0** (`LICENSE.md`).

**Architecture:** Entry: `pwnagotchi/cli.py` — `do_auto_mode()` is a simple
deterministic loop: recon → group APs by channel → `agent.associate(ap)`
(PMKID) → `agent.deauth(ap, sta)` per client (cli.py:44-90). Core classes in
`agent.py` (`Agent(Client, Automata, AsyncAdvertiser)`) talk to bettercap
over its HTTP/WS API (`bettercap.py`, 30s timeout to avoid stuck-loop
wedges). Handshake flow: bettercap writes `.pcapng` files and emits
`wifi.client.handshake` events; agent dedupes and fires
`plugins.on('handshake', ...)` (agent.py:396-419), plus cache + strategy
updates.

**Plugin system** (`plugins/__init__.py`): plugins subclass `Plugin`;
`__init_subclass__` auto-registers instances (line 104-118); any method
named `on_*` becomes a hook. Events are dispatched through per-plugin worker
threads + queues (`PluginEventQueue`) so one slow plugin can't block others;
`loaded`/`config_changed` lifecycle, `options` injected from TOML (`load()`,
line 245-266). Per-callback locks; `get_plugin_metadata()` statically parses
`__description__/__author__/__version__` via AST without importing (nice
pattern); `toggle_plugin()` persists enabled-state to config. Hooks used in
practice: `on_handshake`, `on_internet_available`, `on_webhook`,
`on_ui_setup/update`, `on_unload`, `on_epoch`.

**Personality config** (`defaults.toml` `[personality]`): `deauth`,
`associate`, `channels`, `min_rssi`, `ap_ttl`/`sta_ttl`, `recon_time`,
`max_misses_for_recon`, `throttle_a/throttle_d`, `capture_broken_frames`
(FCS-broken frames kept for hcxtools). Channel strategy is now core, not AI:
`strategy/channels.py` (active-channels + random exploration) and
`strategy/statistics.py`.

**AI removal:** README.md:23 — neural-net "AI destabilized the Wi-Fi
firmware"; replaced by deterministic auto-mode + channel strategy +
`Automata` mood state machine (`automata.py`: epoch-driven
lonely/bored/sad/angry/excited, keyed off `epoch.py` counters — directly
reusable as wifikitty "mood" with XP substituted for encounters).
Personality is expressed via `voice.py` (random quoted strings per state —
cheap charm, zero compute).

**wpa-sec plugin** (`plugins/default/wpa-sec.py`, verified): SQLite state
machine (TOUPLOAD→SUCCESSFULL/INVALID, WAL mode) tracks each pcapng;
uploads on `on_internet_available` via cookie-auth POST, detects validity
from first response line; `skip_until_reload` set prevents hot-loop retries;
downloads potfile (`bssid:sta:ssid:password`), optionally splits into
`.pcapng.cracked` sidecar files (line 282-304); `show_pwd` renders last
cracked line on e-ink via `on_ui_update` (line 353-373); `on_webhook`
renders a stats page. Same pattern in `pwncrack.py` (96 L: converts pcaps
with `hcxpcapngtool -o`, uploads to pwncrack.org with key, downloads
`cracked.pwncrack.potfile` with dedupe).

**External adapters:** no dedicated support — only `main.iface` +
`main.mon_start_cmd` hook (agent.py:94-114) and `utils.iface_channels()`
parsing `iw phy channels` (utils.py:526). The image is nexmon/Pi-3-specific
(`stage3/03-nexmon`).

**Weaknesses:** hard-coded `/etc/pwnagotchi` paths and DB per plugin;
plugin registry is global mutable state with module-name collisions;
`Plugin.__init_subclass__` instantiates at import (side effects); no
dry-run/safety concept; capture quality never graded before upload (INVALID
round-trips); deauth loop sleeps a fixed 1s "to not trigger nexmon firmware
bugs" (cli.py:70) — brittle hardware assumptions.

**Borrowable patterns:**
- SQLite-backed upload state machine w/ status enum + skip-until-reload set
  (wpa-sec.py:100-232) → wifikitty's crack-queue ledger.
- `.pcapng.cracked` sidecar files as the durable "reward event" store;
  potfile as sync source (wpa-sec.py:282-304).
- Per-plugin event queues isolating slow plugins (plugins/__init__.py:35-101).
- `on_internet_available` batching: do all uploads/downloads in one
  connectivity-gated window (cli.py:40-41, wpa-sec.py:157).
- Automata mood machine + voice.py quote tables as the pet-personality layer
  (automata.py, voice.py).
- Personality knobs as bettercap settings pushed via `set wifi.rssi.min` etc.
  (agent.py:83-92).
- Channel strategy as "exploit known + explore random" (strategy/channels.py).

## 2. pwnagotchi_plugins (AlienMajik) — probenpwn.py

**Purpose/state:** MIT-licensed repo (probenpwn itself declares
`__license__ = 'GPL3'` — inconsistent, avoid). probenpwn.py v3.4.1, 2457
lines: scapy-based alternative attack engine.

**Quiet association attacks** (`attack_target`, line 2049-2185): per AP it
runs, with no deauth: `pmkid_association_attack` — Dot11AssoReq with a
hand-built minimal RSN IE (`_build_rsn_ie`, line 1432: version=1,
group/pairwise OUI `\x00\x0f\xac` + CCMP(4), AKM PSK(2)/SAE(8)) — hoping the
AP answers assoc-resp containing PMKID; `auth_frame_harvest` (open/shared/FT
auth seq1); `reassociation_pmkid_attack` (Dot11ReassoReq + SSID IE + RSN,
line 1483); `probe_with_rsn` (probe req with SAE RSN IE). All optional via
toggles; results land in pcapng for bettercap/hcxtools to parse. Then
WPA3-downgrade, FT, TDLS, mesh, EAPOL-start/logoff injection, null-data,
CSA, PS-poll, MIMO variants; **deauth only if `personality.deauth`** and
probabilistically scaled (line 2148); associate similarly (line 2172).

**PMF-specific techniques** (verified function map): `_pmf_assoc_sleep`,
`_pmf_bad_msg`, `_pmf_rsn_corrupt`, `_pmf_frag`, `rsn_corrupt_variants`,
`frag_variants` — deliberate malformed/edge-case RSN handling for
PMF-protected BSSes (complements pwnagotchi-zero's CSA-lure approach).

**Modes:** `tactical` (default), `maniac` (adds beacon/probe-resp/auth/assoc
floods, line 2134), `adaptive` — every 10 epochs recomputes success-rate vs
density: rate<0.2 & density>30 → maniac; rate>0.4 or sparse → tactical
(line 2424-2433). A mobility score (`calculate_mobility_score`, line 1301)
scales `recon_time/ap_ttl/sta_ttl/deauth_prob/assoc_prob/min_rssi/throttle_*`
within `scaling_bounds` (line 318-327) and **writes them back into
`agent._config['personality']`** (line 2438-2441).

**External tools:** detect via `_check_tool` (probe, not `--version`,
line 433); mdk4/hcxdumptool only detected, never invoked (dead config —
weakness); bully/reaver for WPS with output-scraped PIN saved to
`<bssid>_<tool>.pin` and process terminated early on PIN match (line
1584-1629); aireplay-ng deauth fallback. Concurrency capped by
`external_semaphore` (MAX_CONCURRENT_EXTERNAL) and process list tracked for
cleanup.

**Safety:** `dry_run` gates every attack path (line 2069, 1547); per-AP
`AdaptiveTokenBucket` rate limiters that tighten on failure (line 198-225);
TTL caches + cooldowns/blacklist (86400s); min-heap retry queue bounded by
MAX_RETRY_QUEUE (line 2187); system-load check pauses attacks (line 600,
2064); low-battery/high-CPU thresholds; exponential backoff base; 30-day
blacklist TTL; persistent state file (`_save_state`/`_load_state`, line
519-598) so cooldowns/blacklists survive reboots.

**Borrowable patterns:**
- Hand-built RSN IE assoc/reassoc PMKID probes as the "quiet" first-pass
  before any deauth (probenpwn.py:1432-1501) — ideal for battery-friendly
  wifikitty.
- Adaptive mode switching on measured success rate (line 2424) — map
  directly to wifikitty XP-loop: cracks feed mode selection.
- Dry-run + per-AP token-bucket throttles + system-load/battery gating as a
  mandatory safety layer (lines 373, 198, 600).
- Persistent state file so cooldowns/blacklists survive reboots.
- WPS PIN scraping → file sidecar (line 1621) as another reward channel.
- Avoid: mutating another module's config in place (line 2440); 2457-line
  god-plugin; detection-only tool integrations.

## 3. pwn-companion

**Purpose/state:** Android app + `pwn-companion.py` Pi plugin implementing
"brain offload": phone = screen, GPS, cracking compute, and channel
steering; Pi just hunts. License: **GPL-3.0** (`LICENSE`). Well documented
(`ARCHITECTURE.md`, `docs/HOW_IT_WORKS.md`).

**Transport:** Android BT-tethering creates `bt-pan/bnep0`; app runs a Ktor
WebSocket server on :8081 and UDP-announces `ws://ip:8081` on :8888
(UdpAnnouncementService, BluetoothTetherMonitor — note the lesson: don't
require INTERNET capability for BT-PAN networks). Pi plugin binds UDP with
SO_BINDTODEVICE, connects WS. Pi side also shares phone internet over the
same link, enabling wpa-sec upload. On the Pi, `plugins/default/bt-tether.py`
(in pwnagotchi repo, 1054 L) wraps a core `pwnagotchi/bluetooth/` service,
persists last phone MAC for auto-reconnect, and fires
`on_bt_tether_connected` events.

**Protocol** (ARCHITECTURE.md tables; pwn-companion.py 3086 lines): JSON
messages — plugin→app: `ready`, `status` (mood, wpa-sec state), `image`
(base64 e-ink frame ~1/s), `network_event` (typed subtypes:
handshakes_captured/discovered/anomaly/high_value_target/connection_
success/connection_failure/scan_complete, each carrying real channel+BSSID),
`autotune_stats` (per-channel handshake/deauth counts + AP/client density),
`device_telemetry` (temp/cpu/mem, RL "reward", mood counters),
`capture_history` (geolocated captures graded for crackability `quality` +
hashcat-22000 hash), `cracked` (bssid→password map). App→plugin: `gps`,
`command` (executed off the event loop, acked via `command_received`).

**Steering/cracking:** `services/BanditCore.kt` — UCB1 channel bandit with
**pull decay for recency** (exploit = normalized handshakes+clients; explore
shrinks as channels are sampled); `ai/HuntAdvisor.kt` is deliberately *not*
a second engine — it surfaces operator warnings and feeds voice facts.
On-phone cracking: `crack/` package (WpaCracker, NativeWpaCracker,
CrackQueue/CrackEngine/CrackCheckpoint with battery-aware PowerPolicy,
Keygen/MangleRules, CrackStore). Geo sidecars: `.gps.json` written per
capture with band derived from channel independent of GPS fix, plus a
backfill window for late fixes (pwn-companion.py:884-978).

**Weaknesses:** hard dependency on a specific phone + two plugins; message
schema is ad-hoc JSON with no versioning; base64 image mirroring at 1/s is
heavy for BT-PAN; `cracked` matching by BSSID only.

**Borrowable patterns:**
- Thin-client split: device keeps a deterministic hunt loop + persistent
  sidecars; heavy compute (cracking, steering, storage) lives elsewhere
  (README "Why the brain lives on the phone").
- UCB1-with-decay channel bandit as the reward-feedback core (BanditCore.kt:19-47)
  — exactly wifikitty's "XP" steering.
- Crackability grading (`quality`: pmkid/eapol/partial) + hash22000 sidecars
  at capture time so the crack loop never re-parses pcaps
  (pwn-companion.py:955-967).
- `capture_history`/`cracked` event types: live push of single results
  rather than batch rescan (line 968-977).
- GPS/channel sidecar decoupling + backfill window (line 925-945).
- UDP-announce → WS-connect discovery with DHCP retry (ARCHITECTURE.md BT
  flow).

## License note

Both pwnagotchi and pwn-companion are GPL-3.0; the plugins repo is MIT
overall (though probenpwn declares GPL3). wifikitty can safely borrow
*patterns*; copying GPL code verbatim requires GPL compatibility (see
ADR-0008 clean-room rule).