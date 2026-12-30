//! wifikitty engine core — M0 skeleton (ADR-0001 headless-first spine).
//!
//! Pure, host-testable modules only: the generated action catalog
//! (ADR-0007), the single validated dispatch path (ADR-0002), per-target
//! cracked-result manifests (ADR-0004), and a hardware-free simulation
//! harness (PROJECT_PLAN.md §7 / §9-M0). No hardware I/O, no display, no
//! network: everything here runs under `cargo test` on a laptop.

pub mod catalog;
pub mod dispatch;
pub mod engine;
pub mod manifest;
pub mod rewards;
pub mod sim;
