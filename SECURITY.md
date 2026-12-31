# Security policy

## Scope & threat model sketch

wifikitty is a **transmitting** device: it emits 802.11 management frames,
joins Wi-Fi networks, and (later milestones) probes services on joined
networks. Its security story is therefore two-sided:

1. **The device acting on the world** — RF safety and authorization.
   Every state-changing action sits behind a default-off **arm**, a declared
   **risk tier**, scope allow/deny lists, rate limits, and a daily budget,
   all enforced by a single validated dispatch path
   ([ADR-0002](docs/adr/0002-safety-from-configuration.md)). Buttonless by
   design: safety comes from configuration, never from a human in the loop.
2. **The world acting on the device** — adversarial inputs. SSIDs, beacons,
   and service banners are attacker-controlled strings. They pass through
   catalog schema validation (type/range/enum checks, control-character
   rejection, undeclared-param smuggling guards — the triclops P0 lesson)
   before reaching any shell, SQL, or display sink. Secrets never appear in
   logs or on served surfaces.

**Authorized-use framing:** wifikitty is designed for networks you own or are
authorized to test. The README and provisioning presets carry this note; the
dispatch scope policy (allow/deny SSID lists, RSSI floor) is the mechanical
enforcement.

## Reporting a vulnerability

Please **do not** open a public issue for security-sensitive reports.

- Email: security@wifikitty.dev (placeholder until a domain is registered —
  until then, open a draft GitHub security advisory on this repository:
  *Security → Advisories → New draft*).
- Include: affected version/commit, reproduction steps or a minimal
  capture/config, and impact assessment.
- We aim to acknowledge within 7 days and to publish a fix or mitigation
  plan within 30 days for confirmed issues. Credit is given unless you
  prefer anonymity.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.0.x (M0 skeleton) | best effort |
| ≥ 0.1.0 (release candidate: M1–M5 host-proven) | yes |

The canonical security model — dispatch enforcement, the secrets-hygiene
audit, fail-closed discipline — is
[`docs/security-model.md`](docs/security-model.md).