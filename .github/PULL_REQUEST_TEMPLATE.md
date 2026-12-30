## What does this PR do?

<!-- One or two sentences. Link the issue/ADR if any. -->

## Checklist

- [ ] Conventional-commit title (`feat:`, `fix:`, `docs:`, `chore:`, …)
- [ ] `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` pass
- [ ] `ruff check plugins tools && mypy && pytest` pass
- [ ] `python tools/codegen.py` run if `actions/*.json` changed (commit regenerated artifacts)
- [ ] New non-obvious decision has an ADR (`docs/adr/`) + INDEX row
- [ ] Docs-as-code: architecture / security-model / hardware docs updated if behavior changed
- [ ] New behavior covered by a host test or sim-harness scenario (no hardware needed)

## Safety review (if touching dispatch, arms, risk tiers, or actions/)

- [ ] Transmitted/state-changing work stays behind default-off arms + rate limits (ADR-0002)
- [ ] Attacker-controlled strings pass schema validation before any sink (SECURITY.md)