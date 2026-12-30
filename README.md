# wifikitty

> 🚧 **Status: M0 — scaffolding & governance** (in progress). The full build
> plan lives in [`PROJECT_PLAN.md`](PROJECT_PLAN.md) (architecture,
> milestones, ADRs in `docs/adr/`, reference surveys in `docs/research/`).
> All ADRs 0001–0009 are **accepted**; the M0 skeleton below runs with zero
> hardware.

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
cargo run -- sim        # scripted hunt: scan → capture levers → crack-sync → reward,
                        #   then the post-join parity hunt (discover → identify →
                        #   vuln → brute-force → exfil → loot) over fake hosts
cargo run -- engine     # orchestrator loop: scheduled scan/vuln/brute-force/exfil
                        #   through the single dispatch gate + loot/findings JSONL
cargo run -- validate   # dump + validate the generated action catalog
python tools/codegen.py # regenerate catalog artifacts after editing actions/*.json
pytest                  # Python SDK + plugin host + example-plugin tests
```

`sim` runs the whole hunt/reward loop against fake APs and a fake cracker —
including the safety gates denying gated/unarmed actions (ADR-0002). `engine`
runs the autonomous post-join orchestrator (Bjorn-parity loop,
[`docs/bjorn-parity.md`](docs/bjorn-parity.md)): scheduled discovery, per-host
identify, vuln assessment, armed brute-force sweeps and exfil children — all
decisions through the one validated dispatch path. Example plugin contracts
live in [`plugins/examples/`](plugins/examples/).

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/` | Rust core engine skeleton: catalog validation, dispatch gate, manifests, sim harness (ADR-0009) |
| `actions/` | Hand-authored action definitions + JSON schema — the source of truth for the catalog (ADR-0007) |
| `assets/` | Generated catalog consumed by the Rust core (committed; CI enforces freshness) |
| `plugins/` | Python 3.11+ plugin SDK + host skeleton (isolated CPython process, ADR-0009) |
| `tools/` | Codegen + auxiliary Python tooling |
| `config/` | Example configs: arm presets, reward weights |
| `docs/adr/` | Architecture decision records (all accepted) |
| `docs/research/` | Reference-repo surveys (evidence base) |
| `references/` | Shallow clones of prior-art repos used as design study material. **Local only, gitignored.** |

Full planned tree: [`PROJECT_PLAN.md` §6](PROJECT_PLAN.md).

## License

MIT (strategy recorded in
[`docs/adr/0008-license-strategy.md`](docs/adr/0008-license-strategy.md) —
accepted). Reference-project licenses are documented in [NOTICE](NOTICE).