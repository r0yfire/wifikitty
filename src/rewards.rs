//! Reward constants (ADR-0004/0005 wiring points).
//!
//! XP tiering precedent: cyd_loki `addServiceCracked` — cracks are the
//! highest-XP event tier. Post-join service-credential cracks outrank
//! handshake cracks (docs/bjorn-parity.md §2: the learning loop all 14
//! references leave open).

/// XP awarded per cracked handshake/PMKID target.
pub const XP_PER_CRACK: i32 = 100;

/// XP awarded per cracked network service credential — the post-join
/// attacking tier is the highest tier.
pub const XP_PER_SERVICE_CRACK: i32 = 150;
