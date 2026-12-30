# ADR-0002: Safety from configuration — arms, risk tiers, single dispatch path

- **Status:** Accepted (2026-12-30)
- **Date:** 2026-12-30
- **Evidence:** `references/wifi-sapper` (`adr/0029`, `adr/0110`, `adr/0132`,
  `adr/0134`, `docs/security-model.md`), `references/triclops`
  (`dispatch.py:194`, `registry.py:40`, `docs/HARDENING.md`),
  `references/FlipperAgent` (`core/risk.py`, `core/sanitize.py`), surveys in
  `docs/research/`.

## Context

The device has **no buttons**: there is no human to press stop, confirm a
dangerous action, or notice misbehavior. Human-in-the-loop gates therefore
cannot be the safety model:

- FlipperAgent's safety gate only *logs* HIGH-risk calls; real gating assumes
  a human terminal (HITL prompts) — unusable here, but its static risk table
  (`TOOL_RISK_MAP`, unknown tools default MEDIUM) and log sanitization/secret
  redaction port directly.
- triclops has a hard danger-gate (`if spec.danger and not confirm: return
  needs_confirm`) plus a real P0 postmortem: unsanitized args smuggled a
  danger command past the gate → fixed by **validation-before-dispatch** in a
  single code path; also "two disagreeing gates" fixed by routing dashboard
  and MCP through one executor.
- wifi-sapper's resolution for buttonless devices: capabilities ship in every
  binary, but **transmitting requires an explicit default-off arm recorded at
  provisioning** ("capability always present, arming is a recorded operator
  act", ADR-0029). Four independent levers (deauth, PMKID solicitation,
  QoS-Null, BTM), each default-off, plus PMF-aware suppression (ADR-0126).

## Decision

1. **Arms:** every transmitting/joining/exfiltrating capability is default-off
   and can only be armed at provisioning time (captive portal / config file),
   persisted, and versioned. Arms: `passive`, `deauth`, `pmkid_solicit`,
   `qos_null`, `assoc`, `join_attack`, `exfil`, `crack_upload`, `webhook`,
   `llm`.
2. **Risk tiers:** every action in the generated catalog (ADR-0007) declares
   `LOW | MEDIUM | HIGH`; **unknown/missing tier defaults to HIGH**
   (FlipperAgent defaults unknown to MEDIUM — we are stricter because no one
   is watching).
3. **Single validated dispatch path:** one executor validates args (types,
   ranges, enums, control-char rejection) against the action schema, checks
   the arm, risk tier, rate limits, and allow/deny lists, *then* invokes the
   action. No second gate anywhere (triclops lesson).
4. **Scopes:** provisioning records `allow_ssid`/`allow_bssid`,
   `deny_ssid`/`deny_bssid`, `target_rssi_min`, per-action rate limits and
   burst caps, and a daily transmit budget.
5. **Secrets hygiene:** no plaintext credentials on served surfaces or logs;
   webhook payloads identity-only; redaction in the logging path (FlipperAgent
   `core/sanitize.py`; wifi-sapper ADR-0023/0035/0037).

## Consequences

- **Positive:** an auditable safety story ("what can this device do, and when?")
  answerable from config alone; testable policy engine (pure functions);
  under-gating risk (rogue jammer) mitigated by scopes + budgets even when
  armed.
- **Negative:** provisioning UX must explain arms clearly (portal forms with
  plain-language warnings); over-gating frustration mitigated by sane presets
  ("home lab", "field day", "passive only").
- **Neutral:** `docs/security-model.md` becomes a required, reviewed document
  (wifi-sapper precedent).