# wifikitty

> 📋 **Status: planning complete** — the full build plan lives in
> [`PROJECT_PLAN.md`](PROJECT_PLAN.md) (architecture, milestones, ADRs in
> `docs/adr/`, reference surveys in `docs/research/`).

wifikitty is a planned open-source, **non-interactive autonomous Wi-Fi security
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

## Repository layout (planned)

| Path | Purpose |
| --- | --- |
| `references/` | Shallow clones of prior-art repos used as design study material. **Local only, gitignored.** |

## License

MIT (target — strategy recorded in
[`docs/adr/0008-license-strategy.md`](docs/adr/0008-license-strategy.md)).
Reference-project licenses are documented in [NOTICE](NOTICE).