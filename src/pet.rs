//! Pet & personality layer (PROJECT_PLAN §8.7, ADR-0005): the mood
//! ladder + hysteresis and the coin economy — derived state, never
//! chosen (ADR-0005 decision 5: mood comes from L0–L2 state; an LLM
//! writes flavor only, never selects actions — and never picks moods).
//!
//! [`PetPersona`] is the §8.1 pet consumer of the event spine: it
//! observes the same [`EngineEvent`]s the reward ledger reads (rewarding
//! activity refreshes recency; `PetXp` awards also earn coins,
//! tier-proportional) and derives mood deterministically on the injected
//! clock. Producers publish, consumers observe: the duty loop calls
//! [`PetPersona::tick`] and publishes any committed [`MoodTransition`]
//! as [`EngineEvent::MoodChanged`] — mood changes are auditable, never
//! silent (§9-M4). XP itself stays the reward ledger's book (one source
//! per number); the pet derives *mood + economy* from the same spine.
//!
//! Hysteresis (NeuroVulture 30 s) keeps the pet from flip-flopping: a
//! mood change commits only after the new suggestion persists the whole
//! window; a bounced suggestion restarts it. Economy (Sablina pattern):
//! coins link rewarding activity to pet needs — they decay per idle day
//! ([`RewardWeights::decay_per_idle_day`]), clamp at zero, and an empty
//! purse caps the mood (a hungry pet is never thrilled).

use serde::{Deserialize, Serialize};

use crate::event_bus::EngineEvent;
use crate::loot::{BatteryPolicy, PowerState};
use crate::rewards::RewardWeights;

/// Schema version of `state/pet_state.json`. Bump on incompatible
/// changes; loaders reject anything they don't know (§8.8 "versioned").
pub const PET_STATE_VERSION: u32 = 1;

/// Seconds in a day (idle-decay cadence).
const DAY_S: u64 = 86_400;

/// The mood ladder's states — derived, deterministic (ADR-0005): the
/// pet never "chooses" a mood.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mood {
    /// Duty-cycle rest — critical battery (the engine paused the sweep;
    /// the pet rests with it).
    Sleeping,
    /// Idle past the boredom threshold — the pet wants a target.
    Bored,
    /// Baseline — working, nothing extraordinary.
    Content,
    /// Recent rewarding activity — the pet is thrilled.
    Excited,
}

/// Policy knobs (§8.7): the hysteresis window + ladder thresholds + the
/// economy tier. `config/pet_policy.example.json` is the shipped example
/// and is contract-tested against this struct (weights-as-real-config
/// discipline).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PetPolicy {
    /// Hysteresis (NeuroVulture 30 s): a mood change commits only after
    /// the new suggestion persists this long — no flip-flop.
    #[serde(default = "default_hysteresis_s")]
    pub hysteresis_s: u64,
    /// Rewarding activity within this window keeps the pet Excited.
    #[serde(default = "default_excited_window_s")]
    pub excited_window_s: u64,
    /// Idle past this many seconds drops the pet to Bored.
    #[serde(default = "default_bored_after_s")]
    pub bored_after_s: u64,
    /// Coins earned per point of pet XP — the economy mirrors the XP
    /// ladder (captures < cracks, proportional).
    #[serde(default = "default_coins_per_xp")]
    pub coins_per_xp: i32,
}

fn default_hysteresis_s() -> u64 {
    30
}
fn default_excited_window_s() -> u64 {
    600
}
fn default_bored_after_s() -> u64 {
    3_600
}
fn default_coins_per_xp() -> i32 {
    10
}

impl Default for PetPolicy {
    fn default() -> Self {
        PetPolicy {
            hysteresis_s: default_hysteresis_s(),
            excited_window_s: default_excited_window_s(),
            bored_after_s: default_bored_after_s(),
            coins_per_xp: default_coins_per_xp(),
        }
    }
}

/// The persisted pet state (§8.8 `state/pet_state.json`, versioned):
/// mood + economy + the hysteresis bookkeeping. A restart never loses
/// the pet's mood history mid-hysteresis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PetState {
    /// Schema version — must equal [`PET_STATE_VERSION`] to load.
    pub version: u32,
    /// The committed mood.
    pub mood: Mood,
    /// Coin purse (earned from rewarding activity, decayed per idle day,
    /// clamped at zero — hunger is honest, never negative debt).
    pub coins: i64,
    /// Last rewarding event observed (injected clock; None = never).
    pub last_rewarding_epoch_s: Option<u64>,
    /// Hysteresis: the pending mood suggestion + when it started.
    pub pending_mood: Option<Mood>,
    pub pending_since_epoch_s: Option<u64>,
    /// Idle days already decayed since the last reward — decay is
    /// idempotent: every idle day decays exactly once, no matter how
    /// many ticks straddle it (the 48 h duty demo pinned this).
    /// `serde(default)` keeps pre-field v1 files loadable (they resume
    /// with at-most-one-day-of-decay bookkeeping lost — honest floor).
    #[serde(default)]
    pub days_decayed: u64,
}

impl Default for PetState {
    fn default() -> Self {
        PetState {
            version: PET_STATE_VERSION,
            mood: Mood::Content,
            coins: 0,
            last_rewarding_epoch_s: None,
            pending_mood: None,
            pending_since_epoch_s: None,
            days_decayed: 0,
        }
    }
}

/// A committed mood transition. The duty loop publishes it as
/// [`EngineEvent::MoodChanged`] — auditable, never silent (§9-M4).
#[derive(Debug, Clone, PartialEq)]
pub struct MoodTransition {
    pub from: Mood,
    pub to: Mood,
    /// Plain-language why (the ladder's verdict reason).
    pub reason: String,
}

/// Coins earned for one XP award (tier-proportional; sub-unit awards
/// earn nothing until they add up — honest floor, no fractional coins).
fn coins_for_xp(amount: i32, policy: &PetPolicy) -> i64 {
    if policy.coins_per_xp <= 0 || amount <= 0 {
        return 0;
    }
    (amount / policy.coins_per_xp) as i64
}

/// The pet persona: derives mood + economy from the event spine + the
/// injected power state. Pure observer of events (same discipline as
/// [`RewardLedger`]); the duty loop ticks it on the injected clock and
/// publishes any committed transition.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PetPersona {
    /// Ladder thresholds + hysteresis + economy tier (config).
    pub policy: PetPolicy,
    /// Reward weights — the idle-decay term (`decay_per_idle_day`).
    pub weights: RewardWeights,
    /// Battery policy — critical battery rests the pet with the paused
    /// sweep (§9-M4: mood reacts to battery).
    pub battery: BatteryPolicy,
    /// The persisted state (the §8.8 store round-trips this).
    pub state: PetState,
}

impl PetPersona {
    /// Observe one spine event: rewarding activity refreshes recency
    /// (and the decay ledger); `PetXp` awards also earn coins
    /// (tier-proportional). Everything else is ignored — observers
    /// never miscount.
    pub fn observe(&mut self, event: &EngineEvent, now_epoch_s: u64) {
        match event {
            EngineEvent::PetXp { amount, .. } => {
                self.state.last_rewarding_epoch_s = Some(now_epoch_s);
                self.state.days_decayed = 0;
                self.state.coins += coins_for_xp(*amount, &self.policy);
            }
            EngineEvent::CaptureVerified { .. }
            | EngineEvent::ServiceCracked { .. }
            | EngineEvent::Reward { .. } => {
                self.state.last_rewarding_epoch_s = Some(now_epoch_s);
                self.state.days_decayed = 0;
            }
            _ => {}
        }
    }

    /// One duty tick on the injected clock: idle decay, then the mood
    /// ladder + hysteresis. Returns the committed transition, if any —
    /// the caller publishes it (producers publish, consumers observe).
    pub fn tick(&mut self, now_epoch_s: u64, power: &PowerState) -> Option<MoodTransition> {
        self.apply_idle_decay(now_epoch_s);
        let (suggested, reason) = self.suggest(now_epoch_s, power);
        self.commit(suggested, reason, now_epoch_s)
    }

    /// Idle decay: coins age per idle day (clamped at zero — never
    /// negative debt). Idempotent: [`PetState::days_decayed`] makes
    /// every idle day decay exactly once, no matter how many ticks
    /// straddle it (a reboot or a busy duty loop never over-decays).
    /// The reward recency itself is not decayed; the ladder reads it
    /// directly.
    fn apply_idle_decay(&mut self, now_epoch_s: u64) {
        let decay_per_day = self.weights.decay_per_idle_day;
        if decay_per_day <= 0 {
            return;
        }
        let Some(last) = self.state.last_rewarding_epoch_s else {
            return;
        };
        if now_epoch_s <= last {
            return; // clock guard: never manufacture decay from skew
        }
        let idle_days = (now_epoch_s - last) / DAY_S;
        if idle_days <= self.state.days_decayed {
            return; // already decayed — never twice
        }
        let decay = (idle_days - self.state.days_decayed) as i64 * decay_per_day as i64;
        self.state.coins = (self.state.coins - decay).max(0);
        self.state.days_decayed = idle_days;
    }

    /// The mood ladder (pure, deterministic — ADR-0005 decision 5):
    /// critical battery rests the pet; boredom follows long idle; recent
    /// rewarding activity thrills; low battery caps excitement (no
    /// celebrating on fumes); an empty purse caps it (hunger). Returns
    /// the suggestion + its plain-language reason.
    fn suggest(&self, now_epoch_s: u64, power: &PowerState) -> (Mood, String) {
        // Critical battery: the engine paused the sweep — the pet rests.
        if !self.battery.attacks_allowed(power) {
            return (Mood::Sleeping, "critical battery: duty-cycle rest".into());
        }
        let low_battery =
            matches!(power, PowerState::Battery { pct } if *pct <= self.battery.low_pct);
        let idle_s = self
            .state
            .last_rewarding_epoch_s
            .map(|t| now_epoch_s.saturating_sub(t));
        // Long idle: the pet wants a target.
        if idle_s.is_some_and(|idle| idle >= self.policy.bored_after_s) {
            return (Mood::Bored, "idle past the boredom threshold".into());
        }
        let mut mood = Mood::Content;
        let mut reason = "baseline: working normally".to_string();
        // Recent rewarding activity: thrilled.
        if idle_s.is_some_and(|idle| idle < self.policy.excited_window_s) {
            mood = Mood::Excited;
            reason = "recent rewarding activity".into();
        }
        // Low battery caps excitement (honest duty cycling).
        if low_battery && mood == Mood::Excited {
            mood = Mood::Content;
            reason = "low battery: excitement capped".into();
        }
        // Hunger caps excitement (Sablina coin-economy pattern).
        if self.state.coins == 0 && mood == Mood::Excited {
            mood = Mood::Content;
            reason = "empty purse: hunger caps mood".into();
        }
        (mood, reason)
    }

    /// Hysteresis commit (NeuroVulture 30 s): a mood change commits only
    /// after the new suggestion persists the whole window; a bounced
    /// suggestion restarts the window. No flip-flop, ever.
    fn commit(
        &mut self,
        suggested: Mood,
        reason: String,
        now_epoch_s: u64,
    ) -> Option<MoodTransition> {
        if suggested == self.state.mood {
            // Current suggestion: any pending window is moot.
            self.state.pending_mood = None;
            self.state.pending_since_epoch_s = None;
            return None;
        }
        match self.state.pending_mood {
            Some(p) if p == suggested => {
                let since = self.state.pending_since_epoch_s.unwrap_or(now_epoch_s);
                if now_epoch_s < since.saturating_add(self.policy.hysteresis_s) {
                    return None; // window still running — not yet
                }
                let from = self.state.mood;
                self.state.mood = suggested;
                self.state.pending_mood = None;
                self.state.pending_since_epoch_s = None;
                Some(MoodTransition {
                    from,
                    to: suggested,
                    reason,
                })
            }
            _ => {
                // New (or bounced-back) suggestion: start the window.
                self.state.pending_mood = Some(suggested);
                self.state.pending_since_epoch_s = Some(now_epoch_s);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rewards::XP_PER_SERVICE_CRACK;

    const T0: u64 = 1_700_000_000;

    fn xp(amount: i32) -> EngineEvent {
        EngineEvent::PetXp {
            amount,
            reason: "test award".into(),
        }
    }

    /// The mood ladder derives deterministically (§8.7/ADR-0005):
    /// recent rewarding activity → Excited, long idle → Bored, critical
    /// battery → Sleeping — each commit hysteresis-gated (the window
    /// boundary is exact, never early, never silent).
    #[test]
    fn mood_ladder_derives_from_activity_battery_and_idle() {
        let mut pet = PetPersona::default();
        // First boot: baseline, no transition.
        assert!(pet.tick(T0, &PowerState::OnAc).is_none());
        assert_eq!(pet.state.mood, Mood::Content);

        // A service crack (the engine's PetXp award) thrills the pet —
        // but only after the hysteresis window (no flip-flop).
        pet.observe(&xp(XP_PER_SERVICE_CRACK), T0 + 1);
        assert_eq!(pet.state.coins, 15, "150 XP / 10 coins-per-XP");
        assert!(
            pet.tick(T0 + 1, &PowerState::OnAc).is_none(),
            "pending, not committed"
        );
        assert_eq!(pet.state.pending_mood, Some(Mood::Excited));
        let t = pet
            .tick(T0 + 31, &PowerState::OnAc)
            .expect("commits after the window");
        assert_eq!((t.from, t.to), (Mood::Content, Mood::Excited));
        assert_eq!(t.reason, "recent rewarding activity");
        assert_eq!(pet.state.mood, Mood::Excited);

        // Long idle (no rewards): bored — threshold, then window.
        assert!(
            pet.tick(T0 + 3_601, &PowerState::OnAc).is_none(),
            "bored pending"
        );
        let t = pet
            .tick(T0 + 3_631, &PowerState::OnAc)
            .expect("bored commits at the window end");
        assert_eq!((t.from, t.to), (Mood::Excited, Mood::Bored));

        // Critical battery: the pet rests with the paused sweep.
        assert!(pet
            .tick(T0 + 3_662, &PowerState::Battery { pct: 4 })
            .is_none());
        let t = pet
            .tick(T0 + 3_692, &PowerState::Battery { pct: 4 })
            .expect("sleep commits");
        assert_eq!(t.to, Mood::Sleeping);
        assert!(t.reason.contains("critical battery"));
    }

    /// Hysteresis (NeuroVulture 30 s): a bounced suggestion never
    /// commits — the window restarts from the bounce; a sustained one
    /// commits exactly at the window end.
    #[test]
    fn hysteresis_blocks_flip_flop() {
        let mut pet = PetPersona::default();
        // Suggest sleeping (critical), bounce back to AC, re-suggest:
        assert!(pet.tick(T0, &PowerState::Battery { pct: 2 }).is_none());
        assert_eq!(pet.state.pending_mood, Some(Mood::Sleeping));
        assert!(pet.tick(T0 + 10, &PowerState::OnAc).is_none()); // == mood → cleared
        assert_eq!(pet.state.pending_mood, None);
        assert!(pet.tick(T0 + 20, &PowerState::Battery { pct: 2 }).is_none());
        // The T0 suggestion would have committed at T0+30 — but it
        // bounced; the window restarted at T0+20, so no commit yet.
        assert!(
            pet.tick(T0 + 30, &PowerState::Battery { pct: 2 }).is_none(),
            "bounced suggestion never commits early"
        );
        assert_eq!(pet.state.mood, Mood::Content);
        // Sustained: commits exactly at the restarted window's end.
        let t = pet
            .tick(T0 + 50, &PowerState::Battery { pct: 2 })
            .expect("commits at window end");
        assert_eq!((t.from, t.to), (Mood::Content, Mood::Sleeping));
    }

    /// Economy (Sablina pattern): coins mirror the XP ladder, decay per
    /// idle day (the configured weight), clamp at zero — and both caps
    /// (low battery, empty purse) keep an Excited mood honest.
    #[test]
    fn economy_earns_decays_and_caps_are_honest() {
        let mut pet = PetPersona::default();
        // Capture-tier award: 100 XP → 10 coins. Crack-tier: +15 (stack).
        pet.observe(&xp(100), T0);
        pet.observe(&xp(150), T0);
        assert_eq!(pet.state.coins, 25);
        // Sub-unit awards earn nothing until they add up (honest floor).
        pet.observe(&xp(5), T0);
        assert_eq!(pet.state.coins, 25);

        // Two idle days decay by the configured weight (1/day default).
        pet.tick(T0 + 2 * DAY_S, &PowerState::OnAc);
        assert_eq!(pet.state.coins, 23);
        // Decay clamps at zero — never negative debt.
        pet.state.coins = 1;
        pet.tick(T0 + 10 * DAY_S, &PowerState::OnAc);
        assert_eq!(pet.state.coins, 0);

        // Hunger caps excitement: an empty purse with recent activity
        // never shows Excited.
        let mut pet = PetPersona::default();
        pet.observe(&xp(150), T0); // coins 15, recent activity
        pet.state.coins = 0; // ...but the purse is empty
        let (mood, reason) = pet.suggest(T0 + 1, &PowerState::OnAc);
        assert_eq!(mood, Mood::Content);
        assert_eq!(reason, "empty purse: hunger caps mood");

        // Low battery caps excitement (no celebrating on fumes).
        let mut pet = PetPersona::default();
        pet.observe(&xp(150), T0);
        let (mood, reason) = pet.suggest(T0 + 1, &PowerState::Battery { pct: 10 });
        assert_eq!(mood, Mood::Content);
        assert!(reason.contains("low battery"));
        // Above the low threshold the same activity thrills.
        let (mood, _) = pet.suggest(T0 + 1, &PowerState::Battery { pct: 50 });
        assert_eq!(mood, Mood::Excited);
    }

    /// Decay is idempotent (the 48 h duty demo pinned this): every idle
    /// day decays exactly once no matter how many ticks straddle it, and
    /// a fresh reward resets the ledger (recency restarts).
    #[test]
    fn idle_decay_is_idempotent_across_ticks() {
        let mut pet = PetPersona::default();
        pet.observe(&xp(150), T0); // coins 15, recency T0
                                   // Tick hourly across two idle days: decay lands once per day.
        for h in 1..=48 {
            pet.tick(T0 + h * 3_600, &PowerState::OnAc);
        }
        assert_eq!(pet.state.coins, 13, "two idle days = two decay, never more");
        assert_eq!(pet.state.days_decayed, 2);
        // A fresh reward resets the ledger.
        pet.observe(&xp(100), T0 + 48 * 3_600);
        assert_eq!(pet.state.days_decayed, 0);
        assert_eq!(pet.state.coins, 23);
    }

    /// The persisted state round-trips typed with the hysteresis
    /// bookkeeping intact (the §8.8 store contract).
    #[test]
    fn pet_state_serde_roundtrip() {
        let mut pet = PetPersona::default();
        pet.observe(&xp(150), T0);
        pet.tick(T0 + 1, &PowerState::OnAc); // pending Excited
        assert_eq!(pet.state.pending_mood, Some(Mood::Excited));
        let json = serde_json::to_string(&pet.state).expect("serialize");
        let back: PetState = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, pet.state);
        assert_eq!(back.version, PET_STATE_VERSION);
    }

    /// Config seam contract: the shipped example policy parses into
    /// [`PetPolicy`] and matches the code defaults (config ↔ code can
    /// never drift silently).
    #[test]
    fn example_policy_config_matches_code() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config/pet_policy.example.json"
        );
        let raw = std::fs::read_to_string(path).expect("example policy file");
        let parsed: PetPolicy =
            serde_json::from_str(&raw).expect("example file parses as PetPolicy");
        assert_eq!(parsed, PetPolicy::default(), "example matches defaults");
    }
}
