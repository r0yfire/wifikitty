# Reference Survey: Agent / MCP Autonomy Repos

Survey date: 2026-12-30. Repos: FlipperAgent, triclops, wifi-sapper (shallow
clones under `references/`). All three are **MIT**.

## 1. FlipperAgent

**Purpose/state:** MIT-licensed (`LICENSE`: MIT, "FlipperAgent Contributors").
MCP server + agent framework for autonomous pentesting; 67+ tools, 17 modules,
mature docs (`docs/architecture.md`, `AGENTS.md`).

**Architecture:** MCP server (`flipperzero-mcp/src/flipper_mcp/`) with a
**ModuleRegistry** (`core/registry.py`) that auto-discovers module packages —
each module implements `get_tools()` / `handle_tool_call()`
(`modules/base_module.py`); no config needed to add tools. Campaign loop =
**Ralph loop** (`.opencode/skills/ralph-loop/SKILL.md`): an orchestrator
spawns fresh-context subagents per phase (recon → research → enumerate →
exploit → report, one agent file each in `.opencode/agents/`), passing state
only through disk: `findings/{phase}.json`, `engagement_state.json`,
`progress.txt`. Hardware paths: Flipper over USB serial (CLIBridge toggles
CLI/RPC modes), ESP32 Marauder WiFi attacks via a custom **dual-CDC UART
bridge** `.fap` (`flipper_apps/uart_bridge/uart_bridge.c`,
`flipperzero-mcp/firmware/tcp_uart_bridge/`) that gives WiFi ops a channel
independent of the main control channel — the key insight for autonomous,
non-blocking attacks. Bjorn-style flow: "cross-protocol pivoting — join
network → nmap → exploit services" (README.md:19); `scripts/campaign_auto.py`
is a deterministic-script layer ("model decides WHAT, script handles HOW")
that auto-persists results into engagement state.

**Safety:** Static risk table `TOOL_RISK_MAP` LOW/MEDIUM/HIGH/BLOCKED
(`core/risk.py`, unknown tools default MEDIUM); BLOCKED = path rules (`/int/`,
`.key`, `.priv`). Audit ring buffer + JSONL (`core/audit.py`), input sanitizer
strips shell metacharacters and redacts `key/token/secret/password` from logs
(`core/sanitize.py`), dual audit trails (server +
`.opencode/plugins/engagement-logger.ts`). BUT the "gate" is soft:
`plugins/safety-gate.ts` only *logs* HIGH-risk calls to stderr — real gating is
the human-in-the-loop exploit phase and `HITL=true`. **Buttonless suitability:
the risk taxonomy and audit/sanitization layers port directly; the
confirmation gate does not — must be replaced by config scopes + rate limits.**

**Provisioning:** None device-side — laptop-centric; env vars only
(`.env.example`, `FLIPPER_TRANSPORT`, `MARAUDER_PORT`). Nothing to borrow for
headless setup.

**Findings/reward:** Per-phase JSON on disk + `core/session.py` state machine;
`modules/vuln_triage/` submits/validates/classifies findings (CVSS). No
cracking/reward feedback loop.

**Weaknesses to avoid:** Safety-by-conversation (approval prompts assume a
human terminal); risk map duplicated in TS and Python (drift risk — noted in
safety-gate.ts comments); no device persistence of scope; findings are ad-hoc
JSON with no schema.

**Borrowable patterns:**
- Static tool risk table with default-MEDIUM for unknowns (`core/risk.py`) →
  wifikitty's config-guardrail taxonomy.
- Ralph-loop disk-mediated phase pipeline: fresh context per phase, state only
  via `findings/*.json` + `engagement_state.json`
  (`.opencode/skills/ralph-loop/SKILL.md`, `docs/architecture.md` §Phase Flow).
- Campaign object with scope (`scope_targets`, `out_of_scope`), target
  expansion tree, iteration cap (default 50) and convergence rules
  (`core/campaign.py`, `docs/architecture.md` §Campaign System) → wifikitty's
  autonomous hunt/crack loop with bounded iterations.
- Deterministic automation scripts wrapping multi-step reasoning
  (`scripts/campaign_auto.py`) → reduces on-device LLM dependency.
- Independent UART side-channel for attacks so control and RF paths never
  block each other (`flipperzero-mcp/firmware/tcp_uart_bridge/main.c`).
- Injection sanitization + secret redaction before logging (`core/sanitize.py`).

## 2. Triclops

**Purpose/state:** MIT (`LICENSE`). Raspberry Pi local-AI operator driving
Flipper Zero, AWOK Biscuit (ESP32-C5), ESP32 Marauder; 238 typed tools, 57
danger-gated; dashboard + MCP server; offline (Ollama Qwen2.5).

**Architecture:** **Tool-schema auto-generation is the headline pattern**:
`triclops/registry.py` generates `tools.json` (238 specs) from each device's
source of truth — Flipper protobuf descriptors (typed params incl.
enums/base64 bytes), Marauder's own live `help` output, Biscuit's GATT/`CMD:`
protocol. Each spec carries params/required, `returns` type, `transport`, and
a `danger` flag; one registry feeds model, dashboard, and MCP server
(`docs/ARCHITECTURE.md`). Single executor `triclops/dispatch.py`: validates
args (rejects `\r\n\0`, `CMD:` smuggling, enum/int/range violations **before**
any device write), then runs `call_tool(name,args,confirm)`. Hardware: BLE
RPC, BLE GATT, USB serial via `devicehub.py`. `intents.py` adds fast regex
intent matching (0.1ms, no LLM) for safe/common commands, falling back to the
model.

**Safety:** Hard danger-gate:
`if spec.get("danger") and not confirm: return needs_confirm`
(`dispatch.py:194`). Danger flags derived from verb heuristics
(`F_DANGER = ("factory_reset","reboot","delete","write",...)`,
`registry.py:40`). Control plane defaults to loopback bind and **refuses to
start on LAN without a token** (`config.example.yaml`, `docs/HARDENING.md`).
HARDENING.md documents a real P0: unsanitized args smuggled a danger command
past the gate → fixed by validation-before-dispatch; also "two disagreeing
gates" fixed by routing dashboard and MCP through one code path.
Human-confirm doesn't work buttonless, but **the danger *flag* in the schema
plus a policy engine evaluating it does** — wifikitty can map danger →
autonomous-allowed only within configured whitelist/rate limits.

**Provisioning:** `config.example.yaml` + copy-to-`config.yaml`; BLE MACs and
serial ports found by scan. Weak: hand-edited config, no first-boot discovery.

**Findings/reward:** No findings store, no reward loop — pure command/router
layer.

**Weaknesses to avoid:** Verb-substring danger tagging is brittle (`"write"`
matching); no audit log (listed as P2 gap in HARDENING.md); no cross-process
device mutex; no persistent connections.

**Borrowable patterns:**
- **Generated tool catalog** with typed JSON-schema params, `required`,
  `returns`, and a `danger` bit per tool, generated from device protocol
  definitions (`triclops/registry.py` → `tools.json`) — wifikitty can
  auto-derive its action schema from its firmware's command table so schema,
  gate, and UI never drift.
- **Single validated dispatch path** with control-char/enum/range rejection
  before hardware writes, plus unified error envelope
  (`triclops/dispatch.py:_validate_args, call_tool`).
- **Fast rule-based intent short-circuit** for common safe actions, model only
  for the uncertain (`triclops/intents.py`).
- **Bind/token policy: refuse to expose control plane without auth**
  (`config.example.yaml` security block).

## 3. WiFi Sapper

**Purpose/state:** MIT (`LICENSE`). Alpha ESP32 firmware: autonomous,
**headless-first** WPA/WPA2 handshake hunter; capture → wpa-sec/pwncrack
upload → hourly cracked-result sync → webhook announce. Very disciplined
engineering culture: ~150 ADRs (`adr/`), slices (`slices/`), `LEDGER.md`,
`docs/security-model.md`, native host-testable core.

**Architecture:** Pure state-machine engine decoupled from any UI:
`src/net/hunt_engine.{h,cpp}` (Phases: Idle → Discovering → Capturing →
Quiescing, per-target scoring + exponential backoff per ADR-0130), channel
hopper, capture queue with persisted retry (`capture_queue.cpp`),
uploader/cracked-fetcher/sync pair per backend (`uploader_wpasec.cpp`,
`cracked_fetcher_pwncrack.cpp`, `cracked_sync.cpp`), and a surface-event bus
(`src/core/event_bus.h`, ADR-0021) so screen/LED/serial/webhook are observers,
never control flow. Four independent **capture levers, each default-off**:
deauth (ADR-0029), clientless PMKID solicitation (ADR-0110), QoS-Null
stimulation for PMF-required/quiet clients (ADR-0132, `qos_null.cpp`), BTM
steering (ADR-0134, experimental), plus PMF-aware deauth suppression
(ADR-0126).

**Safety:** The model to copy for buttonless devices: capabilities ship in
every binary but **transmitting requires an explicit default-off provisioning
arm** — the ADRs argue under-gating (rogue jammer) vs over-gating
(special-build-only), resolving to "capability always present, arming is a
recorded operator act" (`adr/0029-...md`). Four arms give passive/deauth/PMKID/
QoS-Null combos, all off by default. Other invariants
(`docs/security-model.md`): secrets never echoed in served HTML (ADR-0037),
webhook payload structurally cannot contain a password, no plaintext PSK on
shoulder-surfable surfaces, certificate-pinned cloud links, serial channel
read-only, actuation vocabulary absent from shipped builds (ADR-0047).

**Provisioning:** The best headless story of the three: first boot with no
saved network → captive portal AP `Sapper-XXXX` (MAC-derived), passphrase
`sapper-setup`, DNS-hijacked form for WiFi creds + wpa-sec key + webhook + arm
toggles; 3× STA failure auto-falls back to portal for re-provisioning; secrets
in NVS (plaintext — flash encryption tracked as a gap) (`adr/0006-...md`,
`adr/0037`, README "Provisioning"). On-screen instructions when a panel exists
(ADR-0089); Maintenance SoftAP `Sapper-Maint-XXXX` for results review,
auto-resume after 30 min.

**Findings/reward:** Full reward loop: per-BSSID manifests of
captured/submitted/cracked (`submitted_manifest.cpp`, `cracked_manifest.cpp`),
skip-already-cracked targeting (ADR-0059/0061), backoff for never-captured APs
(ADR-0070), rotated-PSK reverification (ADR-0072), per-type webhook push
selectors with identity-only payloads (ADR-0023/0035, `window_notifier.h`,
ntfy/Discord).

**Weaknesses to avoid:** Plaintext secrets at rest; default `sapper-setup`
passphrase if never set; fixed portal credentials; button/board-specific
maintenance gestures (irrelevant but show the complexity buttons add); alpha
instability documented across reverted ADRs (0123/0124 adv-libs).

**Borrowable patterns:**
- **Headless-first spine**: engine never depends on display/input; display
  failure → keep hunting (`adr/0001`, `adr/0045`; `src/hunt_loop.cpp`).
- **Captive-portal first-boot provisioning with MAC-derived SSID + auto
  re-provision fallback + secret-free pre-filled re-provision form**
  (`adr/0006`, `adr/0037`, `src/net/captive_portal.cpp`,
  `provisioning_form.cpp`) — adopt nearly verbatim for wifikitty.
- **Default-off per-capability arms persisted in config, set only at
  provisioning** (`adr/0029`, `adr/0110`, `adr/0132`, `adr/0134`) — this is
  exactly "safety from configuration" for a buttonless pet; add rate
  limits/allowlists on top.
- **PMF-aware attack selection** (suppress deauth on PMF-required, prefer
  QoS-Null/BTM/solicit) (`adr/0126`, `adr/0132`, `adr/0134`) — directly
  usable for handshake capture.
- **Cracking reward loop**: dual-backend upload, hourly sync, per-BSSID dedupe
  manifests, skip-cracked/never-captured backoff, rotated-PSK reverify
  (`src/net/cracked_sync.cpp`, ADR-0059/0061/0070/0072) — the concrete
  reward-feedback design wifikitty needs.
- **Identity-only webhook with per-event-type selectors** (`adr/0035`,
  `src/net/window_notifier.h`).
- **ADR/LEDGER/quality-bar governance** (`adr/INDEX.md`,
  `docs/quality-bar.md`, native host tests) for keeping an autonomous project
  auditable.