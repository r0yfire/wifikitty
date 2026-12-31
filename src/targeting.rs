//! Targeting policy (PROJECT_PLAN §8.5): skip-cracked, never-captured
//! backoff, rotated-PSK reverify (wifi-sapper ADR-0059/0061/0070/0072).
//!
//! Three layers steer where levers go, each fail closed:
//!
//! - **skip-cracked** (in the capture engine): verified material in
//!   flight or cracked is never re-levered — the durable manifest owns
//!   those targets, so the policy survives restarts with it.
//! - **[`BackoffPolicy`]** (never-captured backoff): a BSS that has
//!   resisted capture repeatedly gets *strategic patience* — retry
//!   delays grow exponentially (capped), so levers go where captures
//!   happen. This is layered **over** the tactical decaying blacklist
//!   (§8.3): the blacklist forgets in minutes, backoff remembers for
//!   hours. Only never-captured BSSes are tracked (a manifest row means
//!   the target is owned by the manifest, not the backoff).
//! - **[`ReverifyPolicy`]** (rotated-PSK reverify): a cracked target's
//!   reverify interval elapsed → the row goes back in flight
//!   ([`ManifestState::Reverify`]) to detect PSK rotation. A failed
//!   reverify restores the crack with its PSK intact — a known crack is
//!   never lost to one bad capture.
//!
//! Deterministic and host-testable by construction: injected clock, no
//! I/O of its own. [`BackoffPolicy`] is serde-persistent (§8.8:
//! `state/backoff.json`) so a reboot never forgets a cooled target.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::manifest::{ManifestEntry, ManifestState};

/// Backoff defaults: first retry after 15 minutes, doubling per failure,
/// capped at 24 h (Bjorn-scale cadence — strategic, not tactical).
pub const DEFAULT_BACKOFF_BASE_S: u64 = 900;
pub const DEFAULT_BACKOFF_MAX_S: u64 = 86_400;
/// Reverify defaults: cracked targets are re-levered once a day to
/// detect PSK rotation (wifi-sapper rotated-PSK pattern).
pub const DEFAULT_REVERIFY_INTERVAL_S: u64 = 86_400;

fn default_backoff_base() -> u64 {
    DEFAULT_BACKOFF_BASE_S
}
fn default_backoff_max() -> u64 {
    DEFAULT_BACKOFF_MAX_S
}
fn default_reverify_interval() -> u64 {
    DEFAULT_REVERIFY_INTERVAL_S
}

/// Never-captured backoff (§8.5): per-BSS failure counts with
/// exponential, capped retry delays. Serializable: the record persists
/// across restarts (§8.8) — a reboot never re-spams a cooled target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackoffPolicy {
    #[serde(default = "default_backoff_base")]
    base_delay_s: u64,
    #[serde(default = "default_backoff_max")]
    max_delay_s: u64,
    /// bssid -> (consecutive capture failures, last attempt epoch s).
    /// Only never-captured BSSes land here; a verified capture clears
    /// the record (strategic patience exists to avoid wasting levers on
    /// targets that resist — once one yields, the question is moot).
    #[serde(default)]
    attempts: BTreeMap<String, (u32, u64)>,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        BackoffPolicy {
            base_delay_s: DEFAULT_BACKOFF_BASE_S,
            max_delay_s: DEFAULT_BACKOFF_MAX_S,
            attempts: BTreeMap::new(),
        }
    }
}

impl BackoffPolicy {
    /// Record a failed capture attempt on a never-captured BSS: the
    /// failure count grows and the delay clock restarts.
    pub fn note_failure(&mut self, bssid: &str, now_epoch_s: u64) {
        let entry = self
            .attempts
            .entry(bssid.to_string())
            .or_insert((0, now_epoch_s));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now_epoch_s;
    }

    /// A verified capture clears the record immediately.
    pub fn note_success(&mut self, bssid: &str) {
        self.attempts.remove(bssid);
    }

    /// Consecutive failures recorded for a BSS (0 = unknown).
    pub fn failures(&self, bssid: &str) -> u32 {
        self.attempts.get(bssid).map(|(n, _)| *n).unwrap_or(0)
    }

    /// Current retry delay: `base * 2^(failures-1)`, capped at
    /// [`Self::max_delay_s`] (the shift is clamped so the arithmetic
    /// can never overflow). 0 for unknown BSSes.
    pub fn delay_s(&self, bssid: &str) -> u64 {
        let Some((failures, _)) = self.attempts.get(bssid) else {
            return 0;
        };
        let shift = failures.saturating_sub(1).min(20);
        self.base_delay_s
            .saturating_mul(1_u64 << shift)
            .min(self.max_delay_s)
    }

    /// Fail-closed skip decision: inside the retry delay window.
    pub fn is_skipped(&self, bssid: &str, now_epoch_s: u64) -> bool {
        let Some((_, last)) = self.attempts.get(bssid) else {
            return false;
        };
        now_epoch_s.saturating_sub(*last) < self.delay_s(bssid)
    }
}

/// Rotated-PSK reverify policy (§8.5): when a cracked row is due for a
/// fresh capture. `interval_s == 0` disables reverify (fail-safe: no
/// re-levering of cracked targets until configured otherwise).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReverifyPolicy {
    #[serde(default = "default_reverify_interval")]
    interval_s: u64,
}

impl Default for ReverifyPolicy {
    fn default() -> Self {
        ReverifyPolicy {
            interval_s: DEFAULT_REVERIFY_INTERVAL_S,
        }
    }
}

impl ReverifyPolicy {
    pub fn new(interval_s: u64) -> Self {
        ReverifyPolicy { interval_s }
    }

    /// Due = a Cracked row whose `updated_epoch_s` (the crack time) is
    /// at least `interval_s` behind `now`. Other states are never due.
    pub fn is_due(&self, entry: &ManifestEntry, now_epoch_s: u64) -> bool {
        self.interval_s > 0
            && entry.state == ManifestState::Cracked
            && now_epoch_s.saturating_sub(entry.updated_epoch_s) >= self.interval_s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::CaptureQuality;

    const T0: u64 = 1_700_000_000;

    fn cracked_row(updated: u64) -> ManifestEntry {
        let mut store = crate::manifest::ManifestStore::new();
        store.record_capture(
            "02:00:00:00:00:01",
            "home",
            6,
            false,
            CaptureQuality::Eapol,
            T0,
        );
        store
            .mark_submitted("02:00:00:00:00:01", T0 + 1)
            .expect("submit");
        store
            .mark_cracked("02:00:00:00:00:01", updated)
            .expect("crack");
        store.get("02:00:00:00:00:01").expect("row").clone()
    }

    /// Backoff contract: delays grow exponentially from the base and
    /// cap at the ceiling; the window is measured from the last attempt;
    /// a verified capture clears the record. No permanent grudges.
    #[test]
    fn backoff_grows_capped_and_clears_on_success() {
        let mut bo = BackoffPolicy::default(); // base 900, max 86_400
        assert_eq!(bo.delay_s("b1"), 0);
        assert!(!bo.is_skipped("b1", T0));

        bo.note_failure("b1", T0);
        assert_eq!(bo.failures("b1"), 1);
        assert_eq!(bo.delay_s("b1"), 900, "first retry after the base delay");
        assert!(bo.is_skipped("b1", T0 + 899));
        assert!(
            !bo.is_skipped("b1", T0 + 900),
            "window expires at the delay"
        );

        bo.note_failure("b1", T0 + 900);
        assert_eq!(bo.failures("b1"), 2);
        assert_eq!(bo.delay_s("b1"), 1_800, "delays double per failure");
        assert!(bo.is_skipped("b1", T0 + 900 + 1_799));
        assert!(!bo.is_skipped("b1", T0 + 900 + 1_800));

        // Deep failure streaks cap out — and never overflow.
        for i in 0..40 {
            bo.note_failure("b1", T0 + 100_000 + i * 200_000);
        }
        assert_eq!(bo.delay_s("b1"), 86_400, "delay caps at the ceiling");

        // Success clears the record (the target yielded — patience moot).
        bo.note_success("b1");
        assert_eq!(bo.failures("b1"), 0);
        assert_eq!(bo.delay_s("b1"), 0);
        assert!(!bo.is_skipped("b1", T0 + 200_000));
    }

    /// §8.8 durability: the backoff record survives a restart — a reboot
    /// never re-spams a cooled target (same contract as the blacklist).
    #[test]
    fn backoff_persists_across_restart() {
        let dir = std::env::temp_dir().join(format!(
            "wifikitty-targeting-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let store = crate::state_store::StateStore::new(&dir);
        let mut bo = BackoffPolicy::default();
        bo.note_failure("b1", T0);
        bo.note_failure("b1", T0 + 900);
        store.save_backoff(&bo).expect("save");
        let loaded = store.load_backoff().expect("load").expect("saved");
        assert_eq!(loaded.failures("b1"), 2);
        assert_eq!(loaded.delay_s("b1"), 1_800);
        assert!(loaded.is_skipped("b1", T0 + 1_000));
        // First boot (no file) = empty policy, never an error.
        let fresh = crate::state_store::StateStore::new(dir.join("nothing"));
        assert!(fresh.load_backoff().expect("first boot").is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Reverify contract: only Cracked rows whose crack time is at
    /// least the interval behind `now` are due; interval 0 disables.
    #[test]
    fn reverify_due_only_after_interval() {
        let pol = ReverifyPolicy::default(); // 86_400 s
        let row = cracked_row(T0);
        assert!(!pol.is_due(&row, T0 + 86_399), "not yet due");
        assert!(pol.is_due(&row, T0 + 86_400), "due at the interval");
        assert!(pol.is_due(&row, T0 + 200_000));
        // Non-cracked rows are never due, whatever the clock says.
        let mut store = crate::manifest::ManifestStore::new();
        store.record_capture("02:00:00:00:00:02", "x", 1, false, CaptureQuality::Pmkid, 0);
        let cap = store.get("02:00:00:00:00:02").expect("row").clone();
        assert!(!pol.is_due(&cap, u64::MAX));
        // Disabled policy: never due.
        let off = ReverifyPolicy::new(0);
        assert!(!off.is_due(&row, u64::MAX));
    }
}
