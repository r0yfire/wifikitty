//! wifikitty engine core (ADR-0001 headless-first spine).
//!
//! Pure, host-testable modules only: the generated action catalog
//! (ADR-0007), the single validated dispatch path (ADR-0002), the core
//! event bus + versioned state store spine (PROJECT_PLAN §8.1/§8.8), the
//! headless capture engine with the radio-driver seam and verified
//! capture acceptance (ADR-0003/0006, §8.3), pre-scan gating, per-target
//! cracked-result manifests (ADR-0004), the reward/pet event consumer
//! and the §8.7 pet persona (mood ladder + coin economy + comment
//! ladder + e-ink face service, ADR-0004/0005),
//! and a hardware-free simulation harness
//! (PROJECT_PLAN.md §7). No hardware I/O, no display, no network:
//! everything here runs under `cargo test` on a laptop.

pub mod attack;
pub mod bandit;
pub mod capture_engine;
pub mod catalog;
pub mod comment;
pub mod crack_sync;
pub mod discovery;
pub mod dispatch;
pub mod eink;
pub mod engine;
pub mod event_bus;
pub mod genes;
pub mod join;
pub mod loot;
pub mod manifest;
pub mod pet;
pub mod prescan;
pub mod provision;
pub mod radio;
pub mod rewards;
pub mod sim;
pub mod state_store;
pub mod status;
pub mod targeting;
