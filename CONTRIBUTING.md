# Contributing to wifikitty

Thanks for your interest! wifikitty is an autonomous Wi-Fi security pet built
in the open; the full build plan, milestones, and rationale live in
[`PROJECT_PLAN.md`](PROJECT_PLAN.md).

## Ground rules

- **Authorized use only.** wifikitty transmits RF and joins networks. Only
  point it at networks you own or are authorized to test. See
  [`SECURITY.md`](SECURITY.md) and the safety model in
  [`docs/adr/0002-safety-from-configuration.md`](docs/adr/0002-safety-from-configuration.md).
- **Every non-obvious decision gets an ADR.** Copy the format of
  `docs/adr/NNNN-*.md`; update `docs/adr/INDEX.md` in the same PR.
- **Evidence-based design.** Prior-art claims cite concrete files in the
  reference surveys under `docs/research/` (the `references/` clones are
  local study material — gitignored, see [NOTICE](NOTICE)).

## Development setup

Toolchains (ADR-0009): Rust stable + Python 3.11+.

```sh
# Rust
rustup toolchain install stable
rustup component add rustfmt clippy
rustup target add arm-unknown-linux-gnueabihf   # Pi Zero W cross-check

# Python
python3 -m venv .venv && . .venv/bin/activate
pip install ruff mypy pytest
```

Run everything the way CI does:

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo check --target arm-unknown-linux-gnueabihf
ruff check plugins tools && mypy && pytest
python tools/codegen.py --check
```

The hardware-free demos are the fastest way to see the system work — each
is a self-checking exit artifact with a byte-stable exit line:

```sh
cargo run -- sim          # scripted hunt: scan → capture → crack → reward
cargo run -- lab          # the unattended autonomous hunt (§9-M3 exit)
cargo run -- pet          # the 48h pet duty cycle (§9-M4 exit)
cargo run -- provision    # the provisioning portal flow (§9-M5 exit)
cargo run -- validate     # dump + validate the generated action catalog
```

## Contributing actions

Actions are **defined, not hand-wired**: add a JSON file under `actions/`
matching [`actions/schema.json`](actions/schema.json), declare its
`risk_tier`, `arm_required`, `parent` gating, and `timeout_s`, then run:

```sh
python tools/codegen.py
```

That regenerates `assets/actions.generated.json` (Rust core),
`plugins/wifikitty_sdk/_generated_catalog.json` (Python SDK), and
`docs/actions.md` — one source of truth, both languages (ADR-0007). CI fails
if the generated artifacts are stale.

Rules of thumb:

- Unknown or missing risk information ⇒ declare `high`; dispatch defaults
  unknown tiers to HIGH anyway.
- Anything that transmits or changes state gets an `arm_required` (default-off).
- Destructive or noisy children declare a `parent` that must succeed first.

## Contributing plugins (Python)

Plugins subclass `wifikitty_sdk.Action`, declare an `action_id` from the
generated catalog, and implement `run()`. `validate_params()` gives you the
same gate errors the Rust dispatch path produces. Keep plugins side-effect
light and deterministic — the host runs them in an isolated process
(ADR-0009).

## Commit & PR style

- Conventional commits (`feat:`, `fix:`, `docs:`, `chore:`, …), scoped PRs.
- Docs-as-code: update `docs/architecture.md` / `docs/security-model.md` /
  `docs/hardware.md` in the same PR as behavior changes.
- New behavior without a host test or sim coverage will not merge.

## Code of conduct

Participation is governed by the code of conduct in
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).