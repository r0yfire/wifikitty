# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-rc.1] — 2026-12-31

First public release candidate: milestones **M0–M5 complete and host-proven**
(unit + integration + contract tests; CI green on every push), per
[`PROJECT_PLAN.md` §9](PROJECT_PLAN.md). All hardware acceptance on the
target Pi Zero W is the single remaining step (final acceptance, §11).

### Added

- **M0 — scaffolding & governance**: action catalog codegen (hand-authored
  `actions/*.json` → Rust + Python artifacts, ADR-0007), the single
  validated dispatch gate (schema → arm → parent → scope → rate limit →
  daily budget, ADR-0002), typed event bus + versioned state store (§8.1/§8.8),
  Python plugin SDK + host (isolated CPython process, ADR-0009), ADRs
  0001–0009, reference surveys (14 repos), the hardware-free sim harness.
- **M1 — capture engine**: radio-driver seam with PMF-aware levers,
  pre-scan gating (decaying blacklist + client-free PMKID escalation),
  verified capture acceptance, per-target manifests, the restart-durable
  headless capture engine (`wifikitty capture` exit demo).
- **M2 — reward loop**: sidecar-gated crack-sync backends (wpa-sec state
  machine / potfile / manual import), targeting policy (skip-cracked,
  never-captured backoff, rotated-PSK reverify), L1 bandits + L2 genes
  learning corrections, composite reward + pet XP (`wifikitty reward` exit
  demo).
- **M3 — join & attack (Bjorn parity)**: join-driver seam with §8.6 portal
  fallback, ARP-first discovery + verified identify, watchdog-wrapped
  brute-force service attacks with parent/child gating, cap-enforced exfil +
  loot taxonomy + reports, battery-aware retry (`wifikitty lab` exit demo;
  parity matrix in `docs/bjorn-parity.md`).
- **M4 — pet & personality**: deterministic mood ladder with hysteresis,
  coin economy with idle decay, three-tier comment ladder (never silent —
  offline template floor), e-ink face rendering behind the driver seam,
  48h unattended duty cycle (`wifikitty pet` exit demo).
- **M5 — hardening & OSS release**: dispatch enforcement durability +
  three-layer high-risk⇒arm enforcement; secrets-hygiene audit (credential-
  free event spine, redaction-on-write audit ring, owner-only sensitive
  books, identity-only webhooks); the §8.6 provisioning portal (presets
  *passive only* / *home lab* / *field day*, default-off arm toggles with
  plain-language warnings) + web/maintenance status surfaces
  (`wifikitty provision` exit demo); canonical docs set (architecture,
  security-model, hardware, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT) and
  the NOTICE license audit.

### Legal note

MIT core (ADR-0008). Clean-room discipline: prior-art repositories are
design-study material only (gitignored `references/`, surveyed in
`docs/research/`); no code from them crosses into `src/` or `plugins/`.
Upstream licenses are documented and audited in [NOTICE](NOTICE).

### Known limitations (tracked in PROJECT_PLAN.md §11)

- On-device work pending final acceptance: dwc2 gadget enumeration fix,
  device-side driver bindings (monitor/STA/portal/ARP/connector/exfil/
  e-ink HAT/TLS transport), and the real-hardware M1/M3/M4 exit demos.
- Orchestrator attack-loop *books* resume (durability across restarts) is
  item 6; the capture engine already resumes fully.

## [0.0.1] — 2026-12-30

M0 skeleton: catalog codegen, dispatch gate, manifests, sim harness,
plugin SDK + host skeleton, governance docs.