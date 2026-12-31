# wifikitty

> 🐱 **Status: v0.1.0 release candidate.** Milestones M0–M5 are complete and
> host-proven (unit + integration + contract tests, CI green on every push);
> the full build plan and evidence live in [`PROJECT_PLAN.md`](PROJECT_PLAN.md)
> (architecture, milestones, ADRs in `docs/adr/`, reference surveys in
> `docs/research/`). Final acceptance on the target hardware (Pi Zero W) is
> the remaining step — see [`docs/hardware.md`](docs/hardware.md).

wifikitty is an open-source, **non-interactive autonomous Wi-Fi security
pet**: a buttonless, battery-powered device with an e-ink face that:

1. **Captures** WPA/WPA2 key material at layer 2 (handshakes + PMKIDs) while
   roaming — in the spirit of
   [pwnagotchi](https://github.com/jayofelony/pwnagotchi);
2. **Joins and attacks** networks it is authorized to test — after
   association it scans services, probes credentials, and collects findings,
   in the spirit of [Bjorn](https://github.com/infinition/Bjorn);
3. **Learns from the crack feedback loop** — captured material gets cracked
   (locally or via a server) and recovered keys feed back into the pet's
   mood, XP, and strategy evolution.

Design decisions are grounded in prior art: 14 reference repositories are
studied locally under `references/` (gitignored — not part of the distributed
tree; see [NOTICE](NOTICE)).

## Quickstart (no hardware needed)

```sh
cargo run -- sim          # scripted hunt: scan → capture levers → crack-sync → reward,
                          #   then the post-join parity hunt (discover → identify →
                          #   vuln → brute-force → exfil → loot) over fake hosts
cargo run -- engine       # orchestrator loop: scheduled scan/vuln/brute-force/exfil
                          #   through the single dispatch gate + loot/findings JSONL
cargo run -- capture      # M1 headless capture engine across epochs, resumed from disk
cargo run -- reward       # M2 reward loop: capture → crack → reward → strategy shift
cargo run -- lab          # §9-M3 exit: the unattended autonomous hunt (join → crack
                          #   → exfil → report, battery pause mid-run, self-checked)
cargo run -- pet          # §9-M4 exit: the 48h unattended pet duty cycle (mood ladder,
                          #   never-silent comments, e-ink faces, mid-hysteresis reboot)
cargo run -- provision    # §9-M5 exit: first-boot portal → owner-only book → STA join
                          #   → identity-only webhook + status surfaces (self-checked)
cargo run -- validate     # dump + validate the generated action catalog
python tools/codegen.py   # regenerate catalog artifacts after editing actions/*.json
pytest                    # Python SDK + plugin host + example-plugin tests
```

Every demo is a self-checking exit artifact with a byte-stable exit line:
`sim` runs the whole hunt/reward loop against fake APs and a fake cracker —
including the safety gates denying gated/unarmed actions (ADR-0002); `lab`,
`pet` and `provision` are the unattended §9-M3/M4/M5 exits (each check inside
the demo is exit evidence — any mismatch fails). The full design is
[`docs/architecture.md`](docs/architecture.md); the security story is
[`docs/security-model.md`](docs/security-model.md) +
[`SECURITY.md`](SECURITY.md). Example plugin contracts live in
[`plugins/examples/`](plugins/examples/).

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/` | Rust core engine: catalog validation, dispatch gate, capture + orchestrator engines, crack-sync, join/discovery/attack seams, loot, reward/pet/comment/e-ink layers, provisioning + status surfaces, versioned state store, sim harness (ADR-0009) |
| `actions/` | Hand-authored action definitions + JSON schema — the source of truth for the catalog (ADR-0007) |
| `assets/` | Generated catalog consumed by the Rust core (committed; CI enforces freshness) |
| `plugins/` | Python 3.11+ plugin SDK + host (isolated CPython process, ADR-0009) |
| `tools/` | Codegen + auxiliary Python tooling |
| `config/` | Example configs: arm presets, reward/pet/comment policies |
| `docs/adr/` | Architecture decision records (all accepted) |
| `docs/research/` | Reference-repo surveys (evidence base) |
| `references/` | Shallow clones of prior-art repos used as design study material. **Local only, gitignored.** |

Full planned tree: [`PROJECT_PLAN.md` §6](PROJECT_PLAN.md).

## License & legal note

MIT (strategy recorded in
[`docs/adr/0008-license-strategy.md`](docs/adr/0008-license-strategy.md) —
accepted). wifikitty is a **clean-room implementation**: prior-art projects
are design-study material only (gitignored `references/` clones, surveyed in
`docs/research/`); no code from them crosses into `src/` or `plugins/` —
ideas and protocol behavior are not copyrightable, copied code would be.
Reference-project licenses are documented and audited in [NOTICE](NOTICE).