# Security model (skeleton — M0)

> Status: placeholder; becomes canonical in M5 (hardening & OSS release).
> The M0 skeleton already enforces the core mechanics — see below and
> [`adr/0002-safety-from-configuration.md`](adr/0002-safety-from-configuration.md).

## Enforcement that exists today

- **Single dispatch gate** (`src/dispatch.rs`): every action passes
  schema validation → arm check → parent gating → scope policy → per-minute
  rate limit → daily budget. There is no second path.
- **Default-off arms**: actions declaring `arm_required` are denied unless
  that arm is armed at provisioning; unknown actions and unknown risk tiers
  are treated as HIGH.
- **Smuggling guards**: undeclared params rejected; control characters
  rejected in strings; numeric ranges and enums enforced (triclops P0 lesson).
- **Sim-proven**: `cargo run -- sim` demonstrates both denial paths
  (parent gate + unarmed arm) on every run.

## Planned (M1–M5)

- Provisioning-time scope policy UI (SSID allow/deny, RSSI floor) — schema
  exists (`ScopePolicy`), wiring lands with the portal (M3).
- Secrets hygiene: no plaintext credentials on served surfaces or in logs;
  webhook payloads identity-only (wifi-sapper ADR-0023/0035/0037 pattern).
- Authorized-use framing carried by README + provisioning presets
  (see [`../SECURITY.md`](../SECURITY.md)).