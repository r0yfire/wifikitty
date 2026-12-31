# Security model (canonical — v0.1.0 release candidate)

> Reviewed 2026-12-31 (m5-docs): this is the canonical security document,
> superseding the M0 placeholder. The mechanics it describes are enforced in
> code and contract-tested; the running evidence log is
> [`PROJECT_PLAN.md` §11](../PROJECT_PLAN.md) items 4/7. The operator-facing
> policy lives in [`../SECURITY.md`](../SECURITY.md); the configuration
> safety model is [ADR-0002](adr/0002-safety-from-configuration.md).

wifikitty is a **transmitting** device, so its security story is two-sided:
the device acting on the world (RF + network effects must be bounded by
configuration, because it is buttonless), and the world acting on the device
(adversarial strings must never reach a sink unvalidated, and secrets must
never leak outward).

## 1. The device acting on the world

- **Single dispatch gate** (`src/dispatch.rs`): every state-changing action
  passes schema validation → arm check → parent gating → scope policy →
  per-minute rate limit → daily transmit budget → failed-attempt cooldown.
  There is no second path — engine, capture loop, and plugin SDK all
  dispatch through it.
- **Default-off arms** (ADR-0002): actions declaring `arm_required` are
  denied unless that arm is armed in the provisioning book; the arm
  vocabulary is drift-pinned **both ways** against the generated catalog, so
  a new catalog arm cannot ship without a provisioning entry.
- **High-risk ⇒ arm enforcement at three layers** (098039f): codegen
  rejects a high-risk action without an arm at build time; `catalog.rs`
  rejects it at load time; the Python SDK loader mirrors both — with Rust
  drift tests and Python rejection tests.
- **Enforcement survives reboot**: the attempt book (`DispatchState`) is
  versioned + typed and persisted (`state/dispatch_state.json`); restart
  tests pin that neither the daily budget nor a cooldown resets
  (`daily_budget_enforcement_survives_restart`,
  `failed_cooldown_survives_restart`).
- **Battery is a gate, not a hint**: critical battery pauses the armed
  sweep audibly (`AttackSweepPaused`); discovery/identify still run, and no
  credential is spent while paused.
- **Authorized-use framing**: the README, the provisioning presets (every
  preset carries a plain-language warning; *field day* warns explicitly
  about aggressive transmit + third-party upload), and the dispatch scope
  policy (allow/deny lists) carry the "networks you own or are authorized
  to test" rule.

## 2. The world acting on the device

- **Adversarial strings** (SSIDs, beacons, service banners) are attacker-
  controlled: they pass catalog schema validation (type/range/enum,
  control-character rejection, undeclared-param smuggling guards — the
  triclops P0 lesson) before reaching any sink, and the attack connector
  re-checks its inputs at execution time (defense in depth).
- **Fail-closed everywhere**: unknown risk information is treated as HIGH;
  unknown schema versions are errors; a corrupt or hand-edited book is
  rejected loudly at load (provision, dispatch state, engine state, pet
  state, manifests); an unverified port scan never satisfies an attack's
  port condition; a broken e-ink panel fails the frame, never the engine.
  Nothing is guessed at dispatch time.

## 3. Secrets hygiene (m5-secrets audit, b4f509e)

The rule: **every secret has exactly one home**; every surface is audited.

| Secret | Only home | Every other surface |
| --- | --- | --- |
| Service credentials | potfile (`potfile/crackedpwd.jsonl`) | never in events, reports, logs |
| WPA/WPA2 PSKs | the manifest row | never in events or join state |
| Wifi credentials, crack-backend key | provision book (`state/provision.json`) | never in events, join state, served pages |

- **Typed credential-free event spine**: `EngineEvent` variants carry
  identities and counts — there is no field a secret could land in.
- **Redaction-on-write audit ring**: the log path masks secret-like fields
  recursively before a line ever hits disk.
- **Owner-only at rest**: every sensitive book is written 0600 with a 0700
  parent dir via `state_store::make_private` at **every write site** (the
  standing rule for future secret-bearing writers; pinned by
  `potfile_is_owner_only`, `manifest_with_psk_is_owner_only`,
  `provision_book_roundtrip_and_fail_closed`, and re-checked live by the
  `wifikitty provision` demo).
- **Identity-only webhooks** (§8.6, wifi-sapper ADR-0023/0035/0037
  pattern): the webhook payload is a three-identity-key type (`event`,
  `subject`, `detail`) — structurally unable to carry a credential — and
  its projection is pinned both ways against the event vocabulary (internal
  mechanics never notify).
- **Served surfaces are secret-free by construction**: the portal page
  renders from SSIDs and warnings only; the maintenance status doc projects
  the books' identity/observability fields and the provision book
  contributes a boolean flag, never its contents (pinned by
  `portal_page_is_identity_only`, `status_doc_never_echoes_secrets`).
- Run reports are host+service-only; docs and git history carry no secrets
  (audited).

## 4. Plugin isolation

Plugins run in an isolated CPython process (ADR-0009) with catalog-validated
registration; the SDK loader mirrors the Rust gate (schema, arms,
risk-tier/arm coupling), so a plugin cannot smuggle an action the core
would deny.

## 5. Residual risk & deferred work

Carried in [`PROJECT_PLAN.md` §11](../PROJECT_PLAN.md): device-side I/O
bindings and the real TLS transport are unbuilt until Pi acceptance (the
host contracts define their behavior); the orchestrator's *books* resume
(attack-loop state across restarts) is item 6. Neither weakens the
enforcement above — both are durability/binding gaps, tracked explicitly.