# Architecture (canonical — v0.1.0 release candidate)

> This is the canonical system-design doc. The full build plan, milestone
> exit criteria, and rationale live in [`PROJECT_PLAN.md`](../PROJECT_PLAN.md)
> §§3–8; decisions are recorded in the ADRs ([`adr/`](adr/INDEX.md)); the
> evidence base is `docs/research/` (14 reference repos surveyed).

## Shape of the system

wifikitty is a **headless-first spine** (ADR-0001): a Rust engine core with
no display or input dependency, everything observable through a typed event
spine and durable books. Two engines share one dispatch gate and one event
bus:

```
actions/*.json ──codegen──▶ assets/actions.generated.json ──▶ catalog.rs
                                   │                            (typed + validated, ADR-0007)
                                   ▼
        capture engine (§8.3)          post-join orchestrator (§8.4, "Bjorn layer")
        levers → radio-driver seam      join → discover → identify → attack → exfil
                │                                   │
                └──────────┬────────────────────────┘
                           ▼
              dispatch.rs — ONE validated path (ADR-0002):
              schema → arm → parent → scope → rate limit → daily budget → cooldown
                           │
                           ▼
              event_bus.rs — typed EngineEvent spine (credential-free, §8.6)
                           │
        ┌──────────────┬───┴────────────┬───────────────┬─────────────┐
        ▼              ▼                ▼               ▼             ▼
   rewards/pet    manifest +       crack_sync      loot taxonomy   status/UI
   (XP/mood,      sidecar-gated    backends        + potfile       doc (§8.6)
   ADR-0004/0005) crack pipeline   (§8.5, ADR-0004) (§8.8)
        │
        ▼
   comment ladder + e-ink face (§8.7 — flavor-only, never state-bearing)
```

All hardware I/O sits behind **injected trait seams** (§7 discipline): the
device binds real drivers on the Pi; the host binds fakes and the *same*
contract tests run under `cargo test` + `pytest` in CI. Every seam has a
producer→consumer contract test — the wiring at the seam is what's proven,
not just each half in isolation (owner policy 2026-12-31; running log in
[`PROJECT_PLAN.md` §11](../PROJECT_PLAN.md) item 4).

## Module map (`src/`)

| Module | Role | Key contract |
| --- | --- | --- |
| `catalog.rs` | Typed action-catalog schema + validation | Consumes `assets/actions.generated.json`; unknown actions/tiers ⇒ HIGH (ADR-0002/0007) |
| `dispatch.rs` | Single validated dispatch path + `Arms` + `DispatchState` | schema → arm → parent → scope → rate → daily budget → cooldown; durable attempt book survives restart (098039f) |
| `radio.rs` | Radio-driver seam (monitor levers) | PMF-aware; no-signal driver rejected fail-closed (§8.2/§8.3) |
| `prescan.rs` | Pre-scan gating | Decaying blacklist + client-free BSSes escalate to PMKID solicitation (pwnagotchi-zero pattern, §8.3) |
| `capture_engine.rs` | M1 headless capture engine | Restart-durable epoch loop (`CaptureEngine::load`); verified capture acceptance; headless (zero-subscriber) operation |
| `manifest.rs` | Per-target capture manifests | Deduped-by-BSSID JSONL state machine captured → submitted → cracked; WPA PSK confined to the manifest row (ADR-0004) |
| `crack_sync.rs` | Crack-sync backends | wpa-sec state machine (real HTTP) / potfile / manual import; sidecar-gated, provenance on events, cross-epoch no-double-count (§8.5) |
| `targeting.rs` | Targeting policy | skip-cracked, never-captured backoff (persistent, capped), rotated-PSK reverify (§8.5) |
| `join.rs` | Join-driver seam + supervisor | STA/portal time-slicing; §8.6 portal fallback (3× failure or empty book); SSIDs only — credentials never ride this seam |
| `discovery.rs` | Discovery connector seam | ARP-first sweep + verified identify (loki pattern, §8.4) |
| `attack.rs` | Service-connector seam | Watchdog-wrapped execution (budget = catalog `timeout_s`); defense-in-depth input re-checks |
| `engine.rs` | Post-join orchestrator | The Bjorn-parity loop: join gate → discovery → identify → armed sweeps → exfil children (§8.4) |
| `loot.rs` | Loot taxonomy + armed exfil + reports | §8.8 layout; cap-enforced exfil; credentials in the potfile only |
| `rewards.rs` | Reward constants + event consumer | Composite reward: XP + crack feedback + bandit/gene corrections (ADR-0004) |
| `bandit.rs` | L1 bandit state | Per-target Thompson proxy + per-strategy UCB, crack-validated credit (§8.5) |
| `genes.rs` | L2 gene store | crystallize → cross → mutate → prune over the crack signal (§8.5) |
| `pet.rs` | Pet persona (§8.7) | Deterministic mood ladder + NeuroVulture 30 s hysteresis + coin economy; pure event observer |
| `comment.rs` | Comment ladder (§8.7) | Three tiers (template floor / on-device / offloaded LLM), flavor-only, never silent |
| `eink.rs` | E-ink face service | Pure pet-state → face projection behind the `EinkDriver` seam; broken panel fails closed |
| `provision.rs` | §8.6 provisioning book + presets | Owner-only versioned book; default-off arm vocabulary drift-pinned against the catalog; identity-only webhook payload type |
| `status.rs` | Web/maintenance UI contract | Typed projection of the books; secret-free by construction (SSIDs/flags only) |
| `state_store.rs` | §8.8 persistence seam | Versioned books, fail-closed loaders, redaction-on-write audit ring, owner-only (0600/0700) sensitive writes |
| `sim.rs` | Hardware-free harness | Fake APs/radio/cracker/hosts/join-view/e-ink; the exit demos run on it |

Python side: `plugins/wifikitty_sdk/` loads the *same* generated catalog
(mirrors the Rust param/arm/risk gate); `plugins/wifikitty_host/` runs
catalog-validated plugins in an isolated CPython process (ADR-0009).

## The event spine

`event_bus.rs` defines `EngineEvent` — a serde-typed, snake-case-tagged
enum (~30 variants) and the only public observability contract: Rust sinks,
JSONL stdout, and the audit log all read the same typed shape. The spine is
**credential-free by construction** (§8.6): service credentials live in the
potfile, WPA PSKs in the manifest row — events carry identities (BSSID,
host, SSID, service) and counts, never secrets.

## Durable books (§8.8)

One data root (`state/`, `logs/`, `potfile/`, `loot/`, `manifests/`,
`policy/`, `genes/`). Every book is versioned; every loader rejects an
unknown version or corrupt shape **fail-closed** — never guesses. Sensitive
books (potfile, manifests, the provisioning book) are written owner-only
(file 0600, dir 0700) via `state_store::make_private` at every write site;
the audit ring is redacted **on write**. The running durability/contract
evidence lives in `PROJECT_PLAN.md` §11 item 4.

## Provisioning & operator surfaces (§8.6)

First boot with no provision book raises the captive portal; the portal
collects wifi credentials, the crack-backend key, a webhook URL, and
default-off arm toggles (each with a plain-language warning) plus the three
shipped presets (*passive only* / *home lab* / *field day*). The book is
owner-only; only SSIDs ride the join seam; the webhook payload is a
three-identity-key type that structurally cannot carry a credential. The
maintenance UI reads one typed projection (`status.rs`) that is secret-free
by construction. All of it is host-proven by `wifikitty provision`.

## Demos (host exit artifacts)

`wifikitty sim | engine | capture | reward | lab | pet | provision |
validate` — each milestone's exit is a runnable, self-checking demo with a
byte-stable exit line (§9). See [`../README.md`](../README.md).