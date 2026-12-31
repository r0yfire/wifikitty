# Example configs

Examples only in M0 — the engine core does not read these files yet; M1
wires them into provisioning (ADR-0002 §4 scope policy, default-off arms).

| File | Purpose |
| --- | --- |
| `arms.example.json` | Which default-off arms are armed for a deployment |
| `reward_weights.example.json` | XP/reward weights for the crack-feedback loop (ADR-0004) — contract-tested against `rewards::RewardWeights` (5f350b7); the engine runs these weights as defaults, user overrides land through the provisioning book's typed `reward_weights` override (`provision::ProvisionConfig`, 2309324); the pet economy's idle-decay term reads `decay_per_idle_day` from here (1d98590) |
| `pet_policy.example.json` | §8.7 pet policy — hysteresis window (NeuroVulture 30 s), mood-ladder thresholds, coin-economy tier (ADR-0005) — contract-tested against `pet::PetPolicy` defaults (1d98590); user overrides land through the provisioning book's typed `pet_policy` override (`provision::ProvisionConfig`, 2309324) |
| `comment_policy.example.json` | §8.7 comment-ladder policy — offloaded-LLM battery rate window (ADR-0005 decision 4) — contract-tested against `comment::CommentPolicy` defaults (4e4bfa4); charm arms (`comment_llm`/`comment_on_device`) are default-off per ADR-0002 |

Keep examples in sync with `actions/*.json` arm names — codegen does not
check config files (yet).