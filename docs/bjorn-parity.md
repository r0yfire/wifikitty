# Bjorn parity matrix

Status: living document (created 2026-12-30 during M0 closure).

Owner directive: *"It should work as good as Bjorn after joining a network,
or better. Same tools, or better."* This doc maps every Bjorn (v1.0.0 alpha
2, `references/Bjorn`) post-network-join capability to its wifikitty
equivalent, names the gap, and pins the work item that closes it. Bjorn is
clean-room reference only (ADR-0008): we match *behavior*, reimplemented
against wifikitty's own catalog/dispatch contracts — no code from
`references/` may cross into `src/` or `plugins/`.

Roadmap mapping: Bjorn-parity behavior is **M3** (join & attack pipeline,
PROJECT_PLAN.md §9). §9's parallelization note allows M3's hardware-free
core (catalog breadth, dispatch-gate semantics, plugin contracts, sim
scenarios) to proceed in parallel with M1 once M0 lands — which is exactly
the current work program, since M1's radio work needs the deferred Pi.

## 1. Capability matrix

| # | Bjorn capability (source) | wifikitty equivalent | Status / gap | Work item |
|---|---|---|---|---|
| 1 | WiFi-join gate: `is_wifi_connected()` blocks the orchestrator until joined (`Bjorn.py`) | Join-driver seam (`src/join.rs`, fbd742f): `Orchestrator.join` gate (default not-joined, fail closed) + `JoinSupervisor` (strike budget → §8.6 captive-portal fallback → reprovision → auto-rejoin) + `JoinLedger` event-sourced fold | **Closed 2026-12-31** (fbd742f): unjoined epochs publish `JoinGateBlocked` and run nothing downstream; contract test `join_events_fold_into_engine_state_and_gate_the_loop` pins events→fold→gate→unblock; `wifikitty engine` demo runs through the seam | done — device-side STA/portal binding follows pi-final-acceptance |
| 2 | Subnet scan: alive-host discovery + 40-port list, `scan_interval: 180` (`scanning.py`, config) | `network.discover_hosts` action + engine-scheduled rescan cadence (180 s default) + host-side discovery connector (`src/discovery.rs`, 4641c9d: ARP-first sweep, CIDR fail-closed, verified port scan/probe, known-IP new-host detection) | **Closed at policy level** (a8e6c30/ad78452) **and connector level** (4641c9d — identify output is the port-condition gate input, contract-pinned); device-side ARP/scan binding follows pi-final-acceptance; port list becomes scan-profile config | done (loop + connector level) |
| 3 | Port-match gating: action fires only if its port is open on that row (`orchestrator.py` `action.port in ports`) | Dispatch gate has no port condition | Gap | Schema `ports` array + fail-closed port-condition gate in `dispatch::check` (request carries verified `open_ports`) |
| 4 | Vuln scan: `nmap --script vuln -T2` every 900 s (`nmap_vuln_scanner.py`) | `attack.vuln_scan` (quick/deep budget tiers) + engine per-host 900 s schedule | **Closed at policy level** (a8e6c30/ad78452); real scanner backend follows M3 drivers | done (loop level) |
| 5 | Credential brute force: connectors for **ftp, ssh, smb, rdp, sql, telnet** with users/passwords wordlists + parallel workers (`actions/*_connector.py`) | `attack.bruteforce_{ssh,ftp,smb,telnet,rdp,sql}` — all six, port-conditioned, armed, watchdog-timed + host-side attack connector seam (`src/attack.rs`, eab8cb9/35da100: injected `ServiceConnector`, Ragnar-style `with_watchdog` hard budget = catalog `timeout_s`, defense-in-depth input re-checks, identify→gating→attack-inputs→exfil contract chain) | **Closed 2026-12-30 at catalog level**; **connector seam landed 2026-12-31** (host-side; device bindings follow pi-final-acceptance) | done — parallel-worker tuning follows real-hardware testing |
| 6 | Parent chaining **per row**: child runs only if parent succeeded *for that host* (`b_parent_action` + per-row status) | `DispatchState.parent_success` keyed per target host ("" = global); any-of `parents` lists supported | **Closed 2026-12-30** (a8e6c30 + ad78452) | done |
| 7 | Retry policy: failed actions retried after 600 s, optional success retry 900 s, per-(action,row) bookkeeping ("battery") | `RetryPolicy` outcome-aware cooldowns per (action,target) on the injected clock + battery-aware scaling (`src/loot.rs` `BatteryPolicy`, c52a3be: injected power state stretches cooldowns at low battery and pauses the armed sweep at critical — `AttackSweepPaused` auditable, never silent; AC/unknown never punished; contract-pinned by `battery_gates_the_attack_sweep`) | **Closed 2026-12-30** (a8e6c30); **battery-aware retry landed 2026-12-31** (c52a3be — §9-M3 exit "retry-delay respecting battery") | done |
| 8 | Blacklists: MAC + IP scan/attack exclusions (`mac_scan_blacklist`, `ip_scan_blacklist`) | `ScopePolicy.deny_hosts` enforced at the dispatch gate + decaying BSSID (MAC) blacklist in the pre-scan gate (`prescan.rs`, durable across restarts) | **Closed for IP/host** (a8e6c30) **and MAC/BSSID** (0eb0c4a + e4e4d24) — the MAC side is better by design: strikes decay, no permanent grudges | done |
| 9 | Exfiltration: `steal_files_{ftp,smb,ssh,rdp,telnet}` + `steal_data_sql`, configured names/extensions (`steal_file_names/extensions`) | `attack.exfil_file` gated by ANY credential crack (any-of `parents`, per target), arm `exfil` default-off + exfil execution seam (`src/loot.rs` `ExfilSource`/`execute_exfil`, c52a3be: injected source fetches, `max_bytes` cap enforced fail-closed — no silent clipping — blob + typed `stolen.jsonl` record under `loot/data_stolen/`; the engine loop runs through it, contract-pinned by `io_seams_feed_cracks_exfil_and_the_loot_taxonomy`) | **Closed at action/gate level** (ad78452) **and execution-seam level** (c52a3be); per-service file pickers follow real connectors (pi acceptance) | done (generic) |
| 10 | Persistence: CSV outputs `scan_results, crackedpwd, data_stolen, vulnerabilities, zombies` (`data/output/`) | Typed manifests (`manifest.rs` + hashcat-22000 sidecars) + §8.8 layout (JSONL, not CSV): loot/findings writers, restart-durable capture-engine state/manifest/blacklist/audit-ring | Better by design; **Closed**: loot/findings JSONL writers (d59d9dd), durable manifests + sidecars (4460da6), restart-resumable capture engine with cumulative audit (e4e4d24), §8.8 loot taxonomy store + run report (`src/loot.rs` `LootStore`/`ReportDoc`, c52a3be: `data_stolen`/`findings`/`reports` + potfile typed append-only manifests; the engine demo self-checks taxonomy↔books agreement and report round-trip) | done |
| 11 | Periodic commentary: themed random comments, 15–30 s delays (`comment.py`) | Pet comment ladder: LLM → on-device model → offline templates, "never silent" (§8.7, M4) — `src/comment.rs` (4e4bfa4): `CommentBackend` flavor-only trait + deterministic themed `TemplateBackend` floor (never silent, no RNG) + `Narrator` ladder resolver with default-off charm arms (`comment_llm`/`comment_on_device`, ADR-0002), Pi-class fail-closed gating, battery rate window; `CommentPosted` spine event (audibly alive, auditable); state-neutrality contract-pinned (`comment_layer_never_changes_pet_or_engine_state` — an arbitrarily-worded armed LLM leaves pet mood/coins/state bit-identical: the LLM never decides, proven at the seam) | **Closed at seam level** (4e4bfa4) — deliberately better (3-tier, never-silent, LLM-never-decides proven); on-device model + offloaded-API transport bindings follow with the device (pi acceptance/M5) | done |
| 12 | Web UI + e-paper status (index/loot/netkb/network/credentials pages, epd display) | M5 web/maintenance UI + M4 e-ink face service; identity-only webhooks, redaction (§8.6) — face service landed at seam level (`src/eink.rs`, e075a30: pure pet-state→face projection + driver-normalized `EinkDriver` trait + `sim::FakeEinkSurface`, contract-pinned byte-identical frame log + fail-closed broken panel) | e-ink face **closed at seam level** (e075a30); web UI + device HAT binding remain (M5 / pi acceptance) — better by design (hygiene rules) | M4/M5 |
| 13 | Manual mode toggle (`manual_mode` config) | Everything is dispatch-gated; provisioning presets ("passive only"/"home lab"/"field day") (§8.6) | Better by design | M5 portal/presets |

## 2. Where wifikitty is structurally ahead (keep, don't regress)

- **Single validated dispatch gate** (`src/dispatch.rs`): schema → arm →
  parent → scope → rate → daily budget, one path, control-char/smuggling
  guards. Bjorn calls action classes directly with no central policy.
- **Default-off arms + explicit risk tiers**: unknown tier = HIGH at
  dispatch. Bjorn attacks everything reachable the moment it joins.
- **Codegen-enforced catalog** (`tools/codegen.py` →
  `assets/actions.generated.json` consumed by Rust *and* the Python SDK):
  one contract, freshness checked in CI. Bjorn discovers actions by
  dynamic import with no schema.
- **Declared watchdog timeouts per action** (`timeout_s` in schema,
  Ragnar pattern) instead of ad-hoc threading.
- **Learning loop**: crack outcomes feed L1 bandit correction + L2 gene
  crystallization + pet XP (ADR-0004/0005) — the gap *all 14 references*
  (Bjorn included) leave open. Capture-side corrections + gene
  crystallization implemented and contract-tested end-to-end (5f350b7);
  service-credential corrections follow the M3 connectors. Post-join
  attacking is the highest-XP tier.
- **Typed manifests + loot taxonomy** instead of loose CSVs; secrets
  hygiene and redaction as first-class rules (§8.6).
- **Clean-room licensing** (MIT core, ADR-0008) — parity without copying.

## 3. M3-first build scope (hardware-free, this work program)

> **Status 2026-12-30:** steps 1–4 below landed (commits a8e6c30, a68f338,
> ad78452) **plus** the orchestrator engine itself (`src/engine.rs`:
> scheduled loop, skip-cracked targeting, loot/findings JSONL) and the
> `wifikitty engine` CLI demo. **2026-12-31:** the join-driver seam landed
> (`src/join.rs`, fbd742f — supervisor + portal fallback + join gate,
> parity row 1 closed), the discovery connector seam (`src/discovery.rs`,
> 4641c9d — ARP-first sweep + verified identify + new-host detection,
> parity row 2 closed at connector level), the attack connector seam
> (`src/attack.rs`, eab8cb9/35da100 — watchdog-wrapped execution +
> gating chain, parity row 5), **and** the engine loop now runs on the
> full `EngineIo` seam bundle (c52a3be — connector-driven cracks, cap-
> enforced exfil, §8.8 taxonomy + report, battery-aware retry; parity
> rows 7/9/10). **M3 exit met host-side** (41dd6a4): `wifikitty lab`
> runs the §9-M3 acceptance unattended — autonomous join → ARP-sweep +
> identify discovery bridged into the loop → watchdog-gated cracks →
> cap-enforced exfil → typed report — with a critical-battery epoch
> pausing the armed sweep audibly mid-run and a due-rescan epoch after
> it; every step is a built-in self-check (join order, scoped discovery
> events, pause-before-crack ordering, books↔taxonomy↔ledger↔audit
> agreement, report round-trip). **M4 personality layer landed
> host-side** (1d98590 + 4e4bfa4): §8.7 mood ladder + NeuroVulture
> hysteresis + coin economy (`src/pet.rs`, `MoodChanged` spine event,
> §8.8 versioned pet-state persistence) and the three-tier comment
> ladder (`src/comment.rs`, `CommentPosted` — never-silent template
> floor, default-off charm arms, LLM-never-decides proven at the seam);
> parity row 11 closed at seam level. The e-ink face service landed at
> seam level (`src/eink.rs`, e075a30 — pure pet-state→face projection +
> `EinkDriver` + fake surface, contract-pinned). **The §9-M4 exit
> itself** (`wifikitty pet`, 3cc1b77): the 48h unattended duty cycle
> runs host-side with built-in self-checks — mood commits the full
> ladder path exactly once (Content→Excited→Content→Bored→Sleeping→
> Bored, hysteresis honored), the sweep pauses audibly on every
> critical-battery epoch with the potfile pinned stable across the
> pause, 56 narrations all answered by the offline template floor
> (no model backends attached — never silent, silence gap bounded by
> the hourly cadence), faces render through the driver seam with
> pause-reason lines surfacing duty cycling, and the pet layer reboots
> mid-hysteresis from §8.8 durable state with the commit landing
> exactly once. What
> remains hardware-bound: the
> device-side bindings themselves (STA/portal, ARP/scan/probe, service
> connectors, file fetches) — the engine consumes them through the
> injected seams.

Ordered, each independently shippable with host checks green:

1. **Catalog breadth** (`actions/*.json` + schema + codegen + regen):
   - `network.discover_hosts` — low risk, arm `join_attack`, scope
     network; params: `cidr` (string), returns `hosts[]`.
   - `attack.vuln_scan` — medium, arm `join_attack`, parent
     `identify_services`; params: `host`, `profile` enum
     (quick/deep → maps to Bjorn's `-T2` cadence budget), returns
     `findings[]`.
   - `attack.bruteforce_ftp` / `attack.bruteforce_smb` /
     `attack.bruteforce_telnet` — high, arm `join_attack`, parent
     `identify_services`, `ports: [<service port>]` port-condition,
     `wordlist` enum as with ssh.
2. **Gate extensions** (`src/dispatch.rs` + schema v0 additive fields):
   - `ports: [int]` on action spec → fail-closed port-condition check
     (request carries `open_ports` from verified scan; missing port info =
     deny, consistent with unknown=HIGH).
   - Per-target parent gating (host param = target key).
   - Retry cooldown accounting per (action,target) with injectable clock.
   - `deny_hosts` in `ScopePolicy`.
3. **Plugin SDK parity** (`plugins/`): regenerated catalog flows through
   `wifikitty_sdk`; host exposes scan/identify/bruteforce plugin contracts
   with the same validation rules (ruff/mypy clean, 3.11+ semantics).
4. **Extended sim hunt** (`src/sim.rs`): scripted network with fake hosts
   (open/closed ports, one vuln-rich, one blacklisted, one cracked-SSH),
   running discover → identify → vuln → brute-force → exfil → loot-record
   persistence, exercising every new denial path (port condition,
   blacklist, retry cooldown, per-target parent) plus XP flow.

Out of M3-first scope (tracked, deferred): device-side STA/portal +
ARP/scan/probe bindings + real-hardware discovery (Pi deferred by owner
2026-12-30; the host-side join-driver, discovery, and attack seams
landed 2026-12-31 — fbd742f + 4641c9d + eab8cb9/35da100 — and the
engine loop runs on the full `EngineIo` seam bundle, c52a3be), rdp/sql
connectors (template exists after ftp/smb land), web/e-ink surfaces (M4/M5),
LLM comment tier (M4).

## 4. Evidence trail

- Bjorn recon 2026-12-30: `orchestrator.py` (parent chaining, port-match,
  retry delays, blacklists, scan/vuln intervals), `actions/*.py` (6
  connectors, 6 steal actions, IDLE, log_standalone),
  `config/shared_config.json` (intervals, portlist[40], blacklists,
  steal_file_names/extensions, timewait knobs), `data/output/` taxonomy
  (scan_results, crackedpwd, data_stolen, vulnerabilities, zombies),
  web/ pages, `comment.py` theme system.
- wifikitty side: `src/dispatch.rs` (gate order), `actions/schema.json`
  (v0 fields incl. arm/parent/timeout), `src/sim.rs` (M0 scripted hunt),
  `plugins/` SDK + generated catalog.