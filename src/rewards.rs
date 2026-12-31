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

use crate::event_bus::EngineEvent;

/// XP awarded per cracked handshake/PMKID target.
pub const XP_PER_CRACK: i32 = 100;

/// XP awarded per cracked network service credential — the post-join
/// attacking tier is the highest tier.
pub const XP_PER_SERVICE_CRACK: i32 = 150;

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
}
