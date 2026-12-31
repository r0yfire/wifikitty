# Example configs

Examples only in M0 — the engine core does not read these files yet; M1
wires them into provisioning (ADR-0002 §4 scope policy, default-off arms).

| File | Purpose |
| --- | --- |
| `arms.example.json` | Which default-off arms are armed for a deployment |
| `reward_weights.example.json` | XP/reward weights for the crack-feedback loop (ADR-0004) — contract-tested against `rewards::RewardWeights` (5f350b7); the engine runs these weights as defaults, user overrides land with provisioning (M5) |

Keep examples in sync with `actions/*.json` arm names — codegen does not
check config files (yet).