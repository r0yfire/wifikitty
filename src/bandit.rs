//! L1 bandit state (PROJECT_PLAN §8.1 `policy/decider` + §8.5, ADR-0004
//! decision 3 "fast" lane; pwn-companion `BanditCore.kt` UCB precedent).
//!
//! KB-scale learning state over two timescales' fast end:
//!
//! - **Per-target** capture statistics (attempts/successes/failures plus
//!   crack-validated corrections). The success estimate is a
//!   Thompson-sampling proxy — the Beta posterior mean
//!   `(successes+α)/(attempts+α+β)` — deterministic by construction so
//!   host tests pin the wiring exactly (sampling adds variance, never
//!   direction; an injected RNG can swap the proxy in later).
//! - **Per-strategy** UCB1 over lever strategies: every capture attempt
//!   is a pull; the reward it banks is the composite-reward telemetry
//!   term ([`crate::rewards::composite_reward`]). Unexplored strategies
//!   rank first (the standard UCB1 exploration guarantee).
//!
//! The corrections are the novel wiring (ADR-0004): a capture "success"
//! that **never cracked** decays when a crack-sync backend answers a
//! conclusive negative, and a crack **retroactively boosts** the target
//! (and banks the crack-validated composite reward on the strategy that
//! produced the material). The L2 gene lane ([`crate::genes`]) consumes
//! the same crack-validated signal on the slow timescale.
//!
//! Deterministic + serializable: [`BanditState`] persists under §8.8
//! `bandit/` so learning survives restarts.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Beta prior for the per-target Thompson proxy: Beta(1,1) (uniform).
pub const THOMPSON_PRIOR: f64 = 1.0;
/// Crack-validated corrections count toward the target score with this
/// weight (documented constant — the seam contract pins the direction).
pub const CRACK_SCORE_WEIGHT: f64 = 1.0;

/// Per-target capture statistics (L1, fast lane).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TargetStats {
    /// Capture attempts spent on this target (any lever).
    pub attempts: u32,
    /// Attempts whose evidence passed verified acceptance (§8.3).
    pub successes: u32,
    /// Attempts rejected by verified acceptance.
    pub failures: u32,
    /// Crack-validated successes (ADR-0004 retroactive corrections).
    pub cracks: u32,
    /// Conclusive-negative crack answers seen (bounded decay ledger: at
    /// most one success step decays per recorded negative).
    #[serde(default)]
    pub negatives: u32,
    /// Composite reward banked for this target (telemetry + crack terms).
    pub reward_sum: f64,
    /// Last update epoch seconds (injected clock).
    pub updated_epoch_s: u64,
}

impl TargetStats {
    /// Thompson-sampling proxy: Beta posterior mean of the capture
    /// success probability. Unknown history → the prior (0.5).
    pub fn thompson_mean(&self) -> f64 {
        (self.successes as f64 + THOMPSON_PRIOR) / (self.attempts as f64 + 2.0 * THOMPSON_PRIOR)
    }

    /// Crack-validated rate: what the reward loop actually confirmed.
    pub fn crack_rate(&self) -> f64 {
        if self.attempts == 0 {
            0.0
        } else {
            self.cracks as f64 / self.attempts as f64
        }
    }

    /// Target ranking score: telemetry estimate + crack-validated
    /// correction. Cracks push a target up; conclusive negatives decay
    /// it back toward the prior.
    pub fn score(&self) -> f64 {
        self.thompson_mean() + CRACK_SCORE_WEIGHT * self.crack_rate()
    }
}

/// Per-strategy UCB1 statistics (L1, fast lane): one row per lever name.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StrategyStats {
    /// Times the strategy was pulled (capture attempts).
    pub pulls: u64,
    /// Composite-reward telemetry banked by the strategy's pulls.
    pub reward_sum: f64,
}

impl StrategyStats {
    /// UCB1 score against the global pull total. Unexplored strategies
    /// return infinity (explored first — the standard guarantee).
    pub fn ucb1(&self, total_pulls: u64) -> f64 {
        if self.pulls == 0 {
            return f64::INFINITY;
        }
        let mean = self.reward_sum / self.pulls as f64;
        let explore = (2.0 * (total_pulls.max(1) as f64).ln() / self.pulls as f64).sqrt();
        mean + explore
    }

    /// Exploitation-only mean (what the strategy has actually banked).
    pub fn mean(&self) -> f64 {
        if self.pulls == 0 {
            0.0
        } else {
            self.reward_sum / self.pulls as f64
        }
    }
}

/// The L1 bandit state: per-target stats + per-strategy UCB, keyed by
/// BSSID / lever name. BTreeMap = deterministic iteration (host tests
/// and audit output pin order).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BanditState {
    #[serde(default)]
    targets: BTreeMap<String, TargetStats>,
    #[serde(default)]
    strategies: BTreeMap<String, StrategyStats>,
    /// bssid → the strategy (lever name) whose verified attempt produced
    /// the material that later cracked. Learning provenance: the L1
    /// credit lane and the L2 gene lane both key on it (ADR-0004).
    #[serde(default)]
    producers: BTreeMap<String, String>,
}

impl BanditState {
    /// One capture attempt with the given strategy (lever name).
    /// `reward_delta` is the composite-reward telemetry term (0 for a
    /// rejection — rejections bank nothing, they only inform).
    pub fn note_attempt(
        &mut self,
        bssid: &str,
        strategy: &str,
        verified: bool,
        reward_delta: f64,
        now_epoch_s: u64,
    ) {
        let t = self.targets.entry(bssid.to_string()).or_default();
        t.attempts = t.attempts.saturating_add(1);
        if verified {
            t.successes = t.successes.saturating_add(1);
            // Fresh validated evidence supersedes stale negative verdicts:
            // the new success earns its own (single) decay opportunity.
            t.negatives = 0;
            // The verified attempt produced material — record which
            // strategy earned it (crack credit + gene crystallization
            // key on this provenance).
            self.producers
                .insert(bssid.to_string(), strategy.to_string());
        } else {
            t.failures = t.failures.saturating_add(1);
        }
        t.reward_sum += reward_delta;
        t.updated_epoch_s = now_epoch_s;
        let s = self.strategies.entry(strategy.to_string()).or_default();
        s.pulls = s.pulls.saturating_add(1);
        s.reward_sum += reward_delta;
    }

    /// ADR-0004 fast correction (crack arrives): retroactively boost the
    /// target — the crack-validated composite banks on the target record;
    /// the strategy that produced the material is credited separately
    /// ([`Self::credit_strategy`]) so the UCB lane sees crack-validated
    /// winners, and the L2 gene lane ([`crate::genes`]) consumes the same
    /// signal on the slow timescale.
    pub fn note_crack(&mut self, bssid: &str, crack_reward: f64, now_epoch_s: u64) {
        let t = self.targets.entry(bssid.to_string()).or_default();
        t.cracks = t.cracks.saturating_add(1);
        t.reward_sum += crack_reward;
        t.updated_epoch_s = now_epoch_s;
    }

    /// Bank crack-validated composite reward on a strategy record (the
    /// lever that produced crackable material). Engine wiring guarantees
    /// the producer strategy has at least one pull (a crack implies a
    /// verified capture), so the credit always moves a real mean.
    pub fn credit_strategy(&mut self, strategy: &str, amount: f64) {
        self.strategies
            .entry(strategy.to_string())
            .or_default()
            .reward_sum += amount;
    }

    /// The strategy that produced this target's crackable material
    /// (the last verified attempt's lever — learning provenance).
    pub fn producer(&self, bssid: &str) -> Option<&str> {
        self.producers.get(bssid).map(String::as_str)
    }

    /// ADR-0004 fast correction (conclusive negative): a "success" that
    /// never cracked decays — one success step back toward the prior.
    /// Bounded: each recorded negative decays at most one success, so
    /// repeated negatives on the same material converge instead of
    /// erasing history (fail-closed learning: failures, cracks, and
    /// attempt counts are never touched).
    pub fn note_negative(&mut self, bssid: &str, now_epoch_s: u64) {
        let Some(t) = self.targets.get_mut(bssid) else {
            return;
        };
        t.negatives = t.negatives.saturating_add(1);
        if t.negatives <= t.successes {
            t.successes = t.successes.saturating_sub(1);
        }
        t.updated_epoch_s = now_epoch_s;
    }

    pub fn target(&self, bssid: &str) -> Option<&TargetStats> {
        self.targets.get(bssid)
    }

    pub fn strategy(&self, name: &str) -> Option<&StrategyStats> {
        self.strategies.get(name)
    }

    /// Total strategy pulls (the UCB1 exploration denominator).
    pub fn total_pulls(&self) -> u64 {
        self.strategies.values().map(|s| s.pulls).sum()
    }

    /// Target ranking, best first (score desc, BSSID asc tie-break —
    /// deterministic). The decider/targeting layer consumes this order;
    /// the capture engine iterates its own hop schedule, so ranking is
    /// query-only (surfaces and policy never steer the loop directly).
    pub fn rank(&self) -> Vec<(String, f64)> {
        let mut rows: Vec<(String, f64)> = self
            .targets
            .iter()
            .map(|(b, s)| (b.clone(), s.score()))
            .collect();
        rows.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_700_000_000;

    /// Telemetry lane: attempts move the Thompson proxy; rejections bank
    /// nothing but inform; strategies accumulate pulls + reward.
    #[test]
    fn telemetry_updates_targets_and_strategies() {
        let mut b = BanditState::default();
        b.note_attempt("b1", "quiet_assoc", true, 10.0, T0);
        b.note_attempt("b1", "quiet_assoc", false, 0.0, T0 + 1);
        let t = b.target("b1").expect("row");
        assert_eq!(t.attempts, 2);
        assert_eq!(t.successes, 1);
        assert_eq!(t.failures, 1);
        assert!((t.thompson_mean() - 0.5).abs() < 1e-9, "prior mean at 1/2");
        let s = b.strategy("quiet_assoc").expect("row");
        assert_eq!(s.pulls, 2);
        assert_eq!(s.reward_sum, 10.0);
        assert_eq!(b.total_pulls(), 2);
    }

    /// ADR-0004 corrections: a crack retroactively boosts the target's
    /// score; a conclusive negative decays a never-cracked success back
    /// toward the prior. Directions are pinned — that is the seam.
    #[test]
    fn crack_corrections_boost_and_negatives_decay() {
        let mut b = BanditState::default();
        // b1: captured, cracked. b2: captured, never cracked.
        b.note_attempt("b1", "quiet_assoc", true, 10.0, T0);
        b.note_attempt("b2", "pmkid_solicit", true, 10.0, T0);
        let before = (
            b.target("b1").unwrap().score(),
            b.target("b2").unwrap().score(),
        );
        assert!((before.0 - before.1).abs() < 1e-9, "symmetric at first");

        b.note_crack("b1", 100.0, T0 + 3_600);
        assert!(
            b.target("b1").unwrap().score() > b.target("b2").unwrap().score(),
            "crack boosts"
        );

        b.note_negative("b2", T0 + 3_600);
        let decayed = b.target("b2").unwrap();
        assert_eq!(decayed.successes, 0, "never-cracked success decays");
        assert!(decayed.score() < b.target("b1").unwrap().score());
        // Bounded: repeated negatives on the same material converge
        // instead of erasing history.
        b.note_negative("b2", T0 + 3_601);
        b.note_negative("b2", T0 + 3_602);
        assert_eq!(b.target("b2").unwrap().successes, 0, "decay is bounded");
        // Failures/cracks are never erased (fail-closed learning).
        assert_eq!(b.target("b1").unwrap().cracks, 1);
        assert_eq!(b.target("b2").unwrap().attempts, 1);
        // Provenance: the verified attempt records its producing strategy.
        assert_eq!(b.producer("b1"), Some("quiet_assoc"));
        assert_eq!(b.producer("b2"), Some("pmkid_solicit"));
        // Fresh validated evidence supersedes stale verdicts: the new
        // success earns its own (single) decay opportunity.
        b.note_attempt("b2", "pmkid_solicit", true, 10.0, T0 + 3_700);
        assert_eq!(
            b.target("b2").unwrap().negatives,
            0,
            "new evidence resets verdicts"
        );
        b.note_negative("b2", T0 + 3_800);
        assert_eq!(
            b.target("b2").unwrap().successes,
            0,
            "and earns its own decay"
        );
        // Unknown targets: negatives are no-ops, ranks skip them.
        b.note_negative("ghost", T0);
        assert!(b.target("ghost").is_none());
    }

    /// UCB1 lane: unexplored strategies rank first; crack-validated
    /// reward shifts the exploitable mean of the winning strategy.
    #[test]
    fn ucb1_ranks_unexplored_first_and_rewards_winners() {
        let mut b = BanditState::default();
        // Unexplored strategies (zero pulls) rank first — the standard
        // UCB1 exploration guarantee.
        assert!(StrategyStats::default().ucb1(0).is_infinite());
        // Two strategies pulled equally; quiet_assoc banks crack reward.
        for _ in 0..4 {
            b.note_attempt("x", "pmkid_solicit", true, 10.0, T0);
            b.note_attempt("y", "quiet_assoc", true, 10.0, T0);
        }
        b.note_crack("y", 100.0, T0 + 1); // target-side only
        let pq = b.strategy("pmkid_solicit").unwrap().mean();
        let qq = b.strategy("quiet_assoc").unwrap().mean();
        assert!((pq - qq).abs() < 1e-9, "strategy means equal pre-credit");
        // Banked crack-validated reward on the strategy record wins.
        b.credit_strategy("quiet_assoc", 100.0);
        assert!(b.strategy("quiet_assoc").unwrap().mean() > pq);
        assert!(
            b.strategy("quiet_assoc").unwrap().ucb1(b.total_pulls())
                > b.strategy("pmkid_solicit").unwrap().ucb1(b.total_pulls())
        );
    }

    /// Ranking is deterministic: score desc, BSSID asc tie-break.
    #[test]
    fn rank_is_deterministic() {
        let mut b = BanditState::default();
        b.note_attempt("02:b", "quiet_assoc", true, 0.0, T0);
        b.note_attempt("02:a", "quiet_assoc", true, 0.0, T0);
        b.note_crack("02:b", 100.0, T0);
        let ranked = b.rank();
        assert_eq!(ranked[0].0, "02:b", "cracked target ranks first");
        // Tie-break: identical scores order by BSSID.
        let mut b2 = BanditState::default();
        b2.note_attempt("02:b", "quiet_assoc", true, 0.0, T0);
        b2.note_attempt("02:a", "quiet_assoc", true, 0.0, T0);
        assert_eq!(b2.rank()[0].0, "02:a", "BSSID asc tie-break");
    }
}
