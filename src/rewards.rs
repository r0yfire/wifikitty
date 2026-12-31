//! Reward loop constants + the reward/pet event consumer (ADR-0004/0005).
//!
//! XP tiering precedent: cyd_loki `addServiceCracked` — cracks are the
//! highest-XP event tier. Post-join service-credential cracks outrank
//! handshake cracks (docs/bjorn-parity.md §2: the learning loop all 14
//! references leave open).
//!
//! [`RewardLedger`] is the §8.1 `reward/`+`pet/` consumer of the event
//! spine: it observes [`EngineEvent`]s (never steers control flow) and
//! accrues the two XP streams separately — pet XP ([`EngineEvent::PetXp`],
//! with a themed kill-feed per §8.7) and the composite-reward stream
//! ([`EngineEvent::Reward`, crack-validated deltas, M2 wiring). Splitting
//! the streams keeps a single crack from being counted twice.

use serde::{Deserialize, Serialize};

use crate::event_bus::EngineEvent;

/// XP awarded per cracked handshake/PMKID target.
pub const XP_PER_CRACK: i32 = 100;

/// XP awarded per cracked network service credential — the post-join
/// attacking tier is the highest tier.
pub const XP_PER_SERVICE_CRACK: i32 = 150;

/// Reward weights for the composite formula (ADR-0004 decision 3:
/// `reward = f(telemetry, crack_outcome)` with configurable weights —
/// NeuroVulture `reward_weights.yaml` model). [`config/reward_weights.example.json`]
/// is the shipped example and is contract-tested against this struct.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RewardWeights {
    /// Crack-validated tier (handshake/PMKID).
    #[serde(default = "default_xp_per_crack")]
    pub xp_per_crack: i32,
    /// Telemetry tier (verified capture).
    #[serde(default = "default_xp_per_capture")]
    pub xp_per_capture: i32,
    /// Post-join service identification tier.
    #[serde(default = "default_xp_per_service_identified")]
    pub xp_per_service_identified: i32,
    /// Idle decay weight (pet economy / gene aging inputs).
    #[serde(default = "default_decay_per_idle_day")]
    pub decay_per_idle_day: i32,
}

fn default_xp_per_crack() -> i32 {
    XP_PER_CRACK
}
fn default_xp_per_capture() -> i32 {
    10
}
fn default_xp_per_service_identified() -> i32 {
    5
}
fn default_decay_per_idle_day() -> i32 {
    1
}

impl Default for RewardWeights {
    fn default() -> Self {
        RewardWeights {
            xp_per_crack: default_xp_per_crack(),
            xp_per_capture: default_xp_per_capture(),
            xp_per_service_identified: default_xp_per_service_identified(),
            decay_per_idle_day: default_decay_per_idle_day(),
        }
    }
}

/// The composite reward for one capture attempt (ADR-0004): the
/// telemetry term lands when evidence passes verified acceptance, the
/// crack-validated term when a crack-sync backend confirms the target —
/// two timescales in one formula. Penalty terms (blindness, inactivity,
/// boredom) arrive as negative telemetry from the caller's view; the
/// formula stays a pure, deterministic sum so host tests pin the wiring.
pub fn composite_reward(weights: &RewardWeights, captured: bool, cracked: bool) -> f64 {
    let mut total = 0.0;
    if captured {
        total += weights.xp_per_capture as f64;
    }
    if cracked {
        total += weights.xp_per_crack as f64;
    }
    total
}

/// One themed kill-feed entry (§8.7: loki pattern, timestamps included).
#[derive(Debug, Clone, PartialEq)]
pub struct KillFeedEntry {
    /// Position in the feed (monotonic per ledger).
    pub seq: usize,
    /// Epoch seconds when the consumer observed the award (injected clock;
    /// events themselves stay clock-free so producers control time).
    pub epoch_s: u64,
    /// Plain-language reason (e.g. "service credential cracked: ssh@…").
    pub reason: String,
    /// XP tier awarded.
    pub amount: i32,
}

/// The reward/pet consumer: accrues XP + kill-feed from engine events.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct RewardLedger {
    /// Pet XP accrued from [`EngineEvent::PetXp`] awards (§8.7).
    pub xp: i32,
    /// Composite-reward delta accrued from crack-validated
    /// [`EngineEvent::Reward`] events (ADR-0004; M2 refines the formula).
    pub composite_delta: i32,
    /// Verified captures observed (L2 pipeline output).
    pub captures: u32,
    /// Crack-validated targets observed (Reward events + service cracks).
    pub cracks: u32,
    /// Themed kill-feed, in observation order (§8.7).
    pub kill_feed: Vec<KillFeedEntry>,
}

impl RewardLedger {
    /// Observe one engine event. Events outside the reward/pet concern are
    /// ignored — observers never steer, and they never miscount.
    pub fn consume(&mut self, event: &EngineEvent, now_epoch_s: u64) {
        match event {
            EngineEvent::CaptureVerified { .. } => self.captures += 1,
            EngineEvent::ServiceCracked { .. } => self.cracks += 1,
            EngineEvent::Reward { delta, .. } => {
                self.composite_delta += delta;
                self.cracks += 1;
            }
            EngineEvent::PetXp { amount, reason } => {
                self.xp += amount;
                self.kill_feed.push(KillFeedEntry {
                    seq: self.kill_feed.len(),
                    epoch_s: now_epoch_s,
                    reason: reason.clone(),
                    amount: *amount,
                });
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ledger accrues each stream exactly once per event and ignores
    /// everything else (no double-counting a crack across streams).
    #[test]
    fn ledger_accrues_streams_without_double_counting() {
        let mut ledger = RewardLedger::default();
        let t = 1_700_000_000;
        ledger.consume(&EngineEvent::Scan { aps: 3 }, t);
        ledger.consume(
            &EngineEvent::CaptureVerified {
                bssid: "02:aa:bb:00:00:01".into(),
                quality: "eapol",
            },
            t,
        );
        ledger.consume(
            &EngineEvent::Reward {
                bssid: "02:aa:bb:00:00:01".into(),
                delta: XP_PER_CRACK,
            },
            t,
        );
        ledger.consume(
            &EngineEvent::PetXp {
                amount: XP_PER_CRACK,
                reason: "handshake cracked: mesh-home".into(),
            },
            t,
        );
        ledger.consume(
            &EngineEvent::ServiceCracked {
                host: "10.0.0.52".into(),
                service: "ssh",
            },
            t,
        );
        ledger.consume(
            &EngineEvent::PetXp {
                amount: XP_PER_SERVICE_CRACK,
                reason: "service credential cracked: ssh@10.0.0.52".into(),
            },
            t + 1,
        );
        assert_eq!(ledger.captures, 1);
        // Reward event + service crack both count as crack observations.
        assert_eq!(ledger.cracks, 2);
        // Streams stay separate: pet XP from PetXp only, composite from
        // Reward only — one crack never lands in both books twice.
        assert_eq!(ledger.xp, XP_PER_CRACK + XP_PER_SERVICE_CRACK);
        assert_eq!(ledger.composite_delta, XP_PER_CRACK);
        assert_eq!(ledger.kill_feed.len(), 2);
        assert_eq!(ledger.kill_feed[0].seq, 0);
        assert_eq!(ledger.kill_feed[1].seq, 1);
        assert_eq!(ledger.kill_feed[1].epoch_s, t + 1);
        assert_eq!(ledger.kill_feed[1].amount, XP_PER_SERVICE_CRACK);
    }

    /// The composite formula (ADR-0004): telemetry + crack-validated
    /// terms, weights configurable, defaults = the shipped constants.
    #[test]
    fn composite_reward_formula_and_weights() {
        let w = RewardWeights::default();
        assert_eq!(w.xp_per_crack, XP_PER_CRACK);
        assert_eq!(w.xp_per_capture, 10);
        assert_eq!(composite_reward(&w, false, false), 0.0);
        assert_eq!(composite_reward(&w, true, false), 10.0, "telemetry only");
        assert_eq!(composite_reward(&w, true, true), 110.0, "both terms");
        assert_eq!(composite_reward(&w, false, true), 100.0, "crack alone");
        // Weights are real configuration, not decoration.
        let w2 = RewardWeights {
            xp_per_crack: 500,
            ..Default::default()
        };
        assert_eq!(composite_reward(&w2, true, true), 510.0);
        // serde round-trip (the config file contract).
        let json = serde_json::to_string(&w).expect("serialize");
        let back: RewardWeights = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, w);
    }

    /// Config seam contract: the shipped example weights parse into
    /// [`RewardWeights`] and match the code defaults (config ↔ code can
    /// never drift silently — codegen does not check config files yet).
    #[test]
    fn example_weights_config_matches_code() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config/reward_weights.example.json"
        );
        let raw = std::fs::read_to_string(path).expect("example weights file");
        let parsed: RewardWeights =
            serde_json::from_str(&raw).expect("example file parses as RewardWeights");
        assert_eq!(parsed, RewardWeights::default(), "example matches defaults");
    }
}
