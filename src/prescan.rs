//! Pre-scan gating (PROJECT_PLAN §8.3, pwnagotchi-zero pattern).
//!
//! The gate between a radio scan and lever work: a **decaying blacklist**
//! (failed capture attempts strike a BSS; strikes decay with elapsed time
//! so targets are never lost forever — battery-friendly, no permanent
//! grudges), a **channel/hop policy** (monitor-phase dwell schedule the
//! real driver consumes), and [`prescan_gate`] — the single decision per
//! scanned BSS: skip (fail closed) or capture with a lever. Client-less
//! BSSes escalate to the client-free elicitation lever (PMKID
//! solicitation, §8.2) instead of being wasted; BSSes with clients keep
//! the PMF-aware [`select_lever`] policy.

use std::collections::HashMap;

use crate::radio::{select_lever, BssInfo, Lever};

/// Default blacklist policy: one strike per failed capture, skip at two
/// strikes, one strike decays every 15 minutes (Bjorn-scale cadence).
pub const DEFAULT_STRIKE_WEIGHT: i32 = 1;
pub const DEFAULT_BLACKLIST_THRESHOLD: i32 = 2;
pub const DEFAULT_DECAY_PERIOD_S: u64 = 900;

/// Default channel/hop policy: 300 ms dwell per hop (inside the
/// `capture.passive` catalog param range — contract-tested), at most 14
/// channels per sweep (monitor-phase duty ceiling, §8.2).
pub const DEFAULT_DWELL_MS: u32 = 300;
pub const DEFAULT_MAX_CHANNELS: usize = 14;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct BlacklistPolicy {
    /// Weight added per failed capture attempt.
    pub strike_weight: i32,
    /// Effective weight at/above which a BSS is skipped.
    pub blacklist_threshold: i32,
    /// Seconds per -1 weight decay tick. `0` disables decay (strikes
    /// persist until [`Blacklist::note_success`] — fail closed).
    pub decay_period_s: u64,
}

impl Default for BlacklistPolicy {
    fn default() -> Self {
        BlacklistPolicy {
            strike_weight: DEFAULT_STRIKE_WEIGHT,
            blacklist_threshold: DEFAULT_BLACKLIST_THRESHOLD,
            decay_period_s: DEFAULT_DECAY_PERIOD_S,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChannelPolicy {
    /// Dwell time per channel hop in ms — feeds the `capture.passive`
    /// `dwell_ms` param (catalog range 50..=5000, contract-tested).
    pub dwell_ms: u32,
    /// Max channels per hop sweep (duty ceiling).
    pub max_channels: usize,
}

impl Default for ChannelPolicy {
    fn default() -> Self {
        ChannelPolicy {
            dwell_ms: DEFAULT_DWELL_MS,
            max_channels: DEFAULT_MAX_CHANNELS,
        }
    }
}

/// Monitor-phase hop schedule: the observed channels in stable
/// first-seen order, deduped and capped by [`ChannelPolicy::max_channels`].
/// The real driver interleaves dwell per channel; the sim harness walks
/// the same schedule so demo and hardware share one ordering contract.
pub fn hop_schedule(bsses: &[BssInfo], policy: &ChannelPolicy) -> Vec<u16> {
    let mut seen: Vec<u16> = Vec::new();
    for bss in bsses {
        if !seen.contains(&bss.channel) {
            seen.push(bss.channel);
        }
        if seen.len() >= policy.max_channels.max(1) {
            break;
        }
    }
    seen.truncate(policy.max_channels.max(1));
    seen
}

/// Decaying blacklist (§8.3): integer strikes, linear decay — deterministic
/// and host-testable by construction. Serializable: strikes persist across
/// restarts (§8.8 durability; pwnagotchi-zero persistent-blacklist precedent)
/// so a reboot never forgets a hot target mid-decay.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Blacklist {
    #[serde(default)]
    policy: BlacklistPolicy,
    /// bssid -> (weight, last failure epoch s).
    #[serde(default)]
    strikes: HashMap<String, (i32, u64)>,
}

impl Blacklist {
    pub fn new(policy: BlacklistPolicy) -> Self {
        Blacklist {
            policy,
            strikes: HashMap::new(),
        }
    }

    /// Record a failed capture attempt (verified acceptance rejected the
    /// evidence): a strike lands and the decay clock restarts.
    pub fn note_failure(&mut self, bssid: &str, now_epoch_s: u64) {
        let entry = self.strikes.entry(bssid.to_string()).or_default();
        entry.0 = entry.0.saturating_add(self.policy.strike_weight);
        entry.1 = now_epoch_s;
    }

    /// A verified capture clears the record immediately (recovery).
    pub fn note_success(&mut self, bssid: &str) {
        self.strikes.remove(bssid);
    }

    /// Current effective weight: landed strikes minus decay ticks
    /// (`elapsed / decay_period_s`), clamped at 0. Unknown BSS → 0.
    pub fn effective_weight(&self, bssid: &str, now_epoch_s: u64) -> i32 {
        let Some((weight, last)) = self.strikes.get(bssid) else {
            return 0;
        };
        if self.policy.decay_period_s == 0 {
            return *weight;
        }
        let ticks = (now_epoch_s.saturating_sub(*last)) / self.policy.decay_period_s;
        weight.saturating_sub(ticks as i32)
    }

    /// Fail-closed skip decision: effective weight at/above threshold.
    pub fn is_skipped(&self, bssid: &str, now_epoch_s: u64) -> bool {
        self.policy.blacklist_threshold > 0
            && self.effective_weight(bssid, now_epoch_s) >= self.policy.blacklist_threshold
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// Hot on the decaying blacklist: never spend a lever on it until
    /// strikes decay (§8.3).
    Blacklisted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    /// Worth a lever — and which one (the gate, not the caller, owns
    /// lever choice: PMF-aware for client BSSes, client-free PMKID
    /// solicitation for client-less ones).
    Capture {
        lever: Lever,
    },
    Skip {
        reason: SkipReason,
    },
}

/// The §8.3 pre-scan gate: one decision per scanned BSS. Blacklist is
/// checked first (fail closed — no lever is spent on a hot target), then
/// the client gate escalates client-less BSSes to the client-free lever.
pub fn prescan_gate(bss: &BssInfo, blacklist: &Blacklist, now_epoch_s: u64) -> GateDecision {
    if blacklist.is_skipped(&bss.bssid, now_epoch_s) {
        return GateDecision::Skip {
            reason: SkipReason::Blacklisted,
        };
    }
    let lever = if bss.clients == 0 {
        // Client-free elicitation (§8.2): PMKID solicitation works with
        // zero associated clients; stimulus levers would fabricate nothing.
        Lever::PmkidSolicit
    } else {
        select_lever(bss.pmf)
    };
    GateDecision::Capture { lever }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_700_000_000;

    fn bss(bssid: &str, channel: u16, pmf: bool, clients: u32) -> BssInfo {
        BssInfo {
            bssid: bssid.into(),
            ssid: "test".into(),
            channel,
            pmf,
            clients,
        }
    }

    /// Decaying-blacklist contract: strikes skip, decay re-admits,
    /// success clears immediately. No permanent grudges, no free passes.
    #[test]
    fn blacklist_strikes_skip_and_decay() {
        let mut bl = Blacklist::default(); // threshold 2, decay 900 s, strike 1
        bl.note_failure("b1", T0);
        assert!(!bl.is_skipped("b1", T0), "one strike is below threshold");
        bl.note_failure("b1", T0 + 10);
        assert!(bl.is_skipped("b1", T0 + 10), "two strikes skip");
        assert_eq!(bl.effective_weight("b1", T0 + 10), 2);
        // Decay is gradual: still hot one tick short, eligible after.
        assert!(bl.is_skipped("b1", T0 + 10 + 899));
        assert!(!bl.is_skipped("b1", T0 + 10 + 900), "one decay tick");
        assert_eq!(bl.effective_weight("b1", T0 + 10 + 1800), 0);
        // Success clears a hot record immediately (recovery).
        bl.note_failure("b2", T0);
        bl.note_failure("b2", T0);
        assert!(bl.is_skipped("b2", T0));
        bl.note_success("b2");
        assert!(!bl.is_skipped("b2", T0));
        assert_eq!(bl.effective_weight("never-seen", T0), 0);
        assert!(!bl.is_skipped("never-seen", T0));
    }

    /// Decay-disabled policy fails closed (strikes persist until success).
    #[test]
    fn decay_disabled_policy_fails_closed() {
        let mut bl = Blacklist::new(BlacklistPolicy {
            decay_period_s: 0,
            ..BlacklistPolicy::default()
        });
        bl.note_failure("b", T0);
        bl.note_failure("b", T0);
        assert!(bl.is_skipped("b", T0 + 1_000_000), "no decay: still hot");
        bl.note_success("b");
        assert!(!bl.is_skipped("b", T0 + 1_000_000));
    }

    /// Gate contract: blacklist beats everything (fail closed); client-less
    /// BSSes escalate to the client-free lever; client BSSes keep the
    /// PMF-aware policy.
    #[test]
    fn gate_decisions_are_fail_closed_and_pmf_aware() {
        let mut bl = Blacklist::default();
        bl.note_failure("hot", T0);
        bl.note_failure("hot", T0);
        let hot = bss("hot", 6, false, 2);
        assert_eq!(
            prescan_gate(&hot, &bl, T0),
            GateDecision::Skip {
                reason: SkipReason::Blacklisted
            },
            "blacklist beats a perfectly capturable target"
        );
        // Client-less → client-free PMKID solicitation (§8.2).
        let empty = bss("empty", 1, false, 0);
        assert_eq!(
            prescan_gate(&empty, &bl, T0),
            GateDecision::Capture {
                lever: Lever::PmkidSolicit
            }
        );
        // Client BSSes: PMF-aware selection unchanged.
        let open = bss("open", 6, false, 2);
        assert_eq!(
            prescan_gate(&open, &bl, T0),
            GateDecision::Capture {
                lever: Lever::QuietAssoc
            }
        );
        let pmf = bss("pmf", 11, true, 1);
        assert_eq!(
            prescan_gate(&pmf, &bl, T0),
            GateDecision::Capture {
                lever: Lever::CsaLure
            }
        );
    }

    /// Hop-schedule contract: observed channels, stable first-seen order,
    /// deduped, capped by the duty ceiling.
    #[test]
    fn hop_schedule_orders_dedupes_and_caps() {
        let bsses = vec![
            bss("a", 6, false, 1),
            bss("b", 11, true, 1),
            bss("c", 6, false, 2), // duplicate channel
            bss("d", 1, false, 0),
        ];
        let policy = ChannelPolicy::default();
        assert_eq!(hop_schedule(&bsses, &policy), vec![6, 11, 1]);
        let capped = ChannelPolicy {
            max_channels: 2,
            ..policy
        };
        assert_eq!(hop_schedule(&bsses, &capped), vec![6, 11]);
        assert!(hop_schedule(&[], &policy).is_empty());
    }

    /// Codegen→policy contract: the default dwell sits inside the
    /// `capture.passive` catalog param range, so the generated catalog and
    /// the hop policy cannot drift apart silently.
    #[test]
    fn dwell_default_is_within_catalog_param_range() {
        let catalog = crate::catalog::Catalog::load_generated().expect("generated catalog");
        let spec = catalog.get("capture.passive").expect("passive action");
        let param = spec
            .params
            .iter()
            .find(|p| p.name == "dwell_ms")
            .expect("dwell_ms param");
        let dwell = ChannelPolicy::default().dwell_ms as f64;
        assert!(
            param.min.is_none_or(|min| dwell >= min) && param.max.is_none_or(|max| dwell <= max),
            "dwell {} outside catalog range {:?}",
            dwell,
            (param.min, param.max)
        );
    }
}
