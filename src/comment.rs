//! Comment ladder (PROJECT_PLAN §8.7, ADR-0005 decision 4): the pet is
//! **never silent**. Three tiers, highest first: offloaded LLM →
//! on-device small model (Pi-class only) → offline template fallback.
//! The LLM writes *flavor only* — it never selects actions, never
//! touches the radio, and its output is rate-limited (battery).
//!
//! [`Narrator`] resolves the ladder against the arming set (ADR-0002
//! default-off discipline — the charm arms [`ARM_COMMENT_LLM`] /
//! [`ARM_COMMENT_ON_DEVICE`] are *policy* arms, not catalog action arms:
//! commenting never dispatches anything) and the injected device class.
//! Fail-closed at every rung: unarmed, off-Pi, rate-limited, errored,
//! or empty output all fall through to [`TemplateBackend`] — the
//! deterministic floor that always answers. Comments ride the spine as
//! [`EngineEvent::CommentPosted`] (the duty loop publishes them):
//! auditable, never silent (§9-M4).

use serde::{Deserialize, Serialize};

use crate::dispatch::Arms;
use crate::pet::Mood;

/// Charm arm: the offloaded LLM comment tier (default-off, ADR-0002).
pub const ARM_COMMENT_LLM: &str = "comment_llm";
/// Charm arm: the on-device small-model tier (default-off; Pi-class only).
pub const ARM_COMMENT_ON_DEVICE: &str = "comment_on_device";

/// Seconds between comments (pwnagotchi `comment.py` 15–30 s pacing
/// pattern) — also the template-selection bucket width: stable within a
/// window, varied across time, never RNG-dependent (testable).
const COMMENT_PACING_S: u64 = 30;

/// Ladder tiers (ADR-0005 decision 4), serialization is the public
/// contract (spine events, audit log).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommentTier {
    /// Offline template floor — always available, never silent.
    Templates,
    /// On-device small model (Pi-class only, armed).
    OnDeviceModel,
    /// Offloaded OpenAI-compatible API (armed, rate-limited).
    OffloadedLlm,
}

/// Why a model tier declined. The ladder treats every error as "fall
/// through to the next rung" — fail-closed, never silent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommentError {
    /// Transport failed (offloaded API unreachable, device model busy).
    Transport(String),
    /// The model answered, but unusably (malformed or blank).
    Malformed(String),
}

/// What a comment narrates — flavor context only, redacted upstream
/// (the spine carries no secrets; §8.6).
#[derive(Debug, Clone)]
pub struct CommentContext<'a> {
    /// The pet's current mood (§8.7 — derived, never chosen).
    pub mood: Mood,
    /// The spine event kind being narrated (e.g. `service_cracked`).
    pub event_kind: &'a str,
    /// Subject detail (BSSID/host/target/count) — already redacted.
    pub subject: &'a str,
    /// Injected clock: pacing bucket + rate-limit bookkeeping.
    pub now_epoch_s: u64,
}

/// A comment-producing backend. Contract: returns *flavor text only* —
/// the caller consumes a string; no backend can steer the engine.
pub trait CommentBackend {
    /// Which ladder rung this backend implements.
    fn tier(&self) -> CommentTier;
    /// Narrate one context. `Err` = decline (the ladder falls through).
    fn narrate(&self, ctx: &CommentContext) -> Result<String, CommentError>;
}

/// Policy knobs (config/comment_policy.example.json is the shipped
/// example, contract-tested against these defaults).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommentPolicy {
    /// Minimum seconds between offloaded-LLM calls (battery rate limit,
    /// ADR-0005 decision 4). Within the window the ladder skips the
    /// LLM rung — templates keep the pet talking.
    #[serde(default = "default_llm_min_interval_s")]
    pub llm_min_interval_s: u64,
}

fn default_llm_min_interval_s() -> u64 {
    30
}

impl Default for CommentPolicy {
    fn default() -> Self {
        CommentPolicy {
            llm_min_interval_s: default_llm_min_interval_s(),
        }
    }
}

/// A resolved narration: the text + which rung answered.
#[derive(Debug, Clone, PartialEq)]
pub struct CommentResult {
    pub text: String,
    pub tier: CommentTier,
}

/// The offline template floor (loki/pwnagotchi comment pattern,
/// original wording — clean-room). Deterministic: selection hashes
/// (event kind, subject, pacing bucket) — no RNG, so the same context
/// always yields the same line (testable, auditable).
#[derive(Debug, Clone, Copy, Default)]
pub struct TemplateBackend;

impl CommentBackend for TemplateBackend {
    fn tier(&self) -> CommentTier {
        CommentTier::Templates
    }
    fn narrate(&self, ctx: &CommentContext) -> Result<String, CommentError> {
        // Event-specific themed line first (when one exists and fits).
        if let Some(lines) = event_table(ctx.event_kind) {
            let pool: Vec<&str> = lines
                .iter()
                .copied()
                .filter(|l| subject_fits(l, ctx.subject))
                .collect();
            if !pool.is_empty() {
                return Ok(pick(&pool, ctx));
            }
        }
        // Mood floor: every mood always has lines — never silent, even
        // for event kinds v1 has no table for.
        let table = mood_table(ctx.mood);
        Ok(pick(table, ctx))
    }
}

/// The ladder resolver. Stateful only in the rate-limit bookkeeping
/// (last offloaded-LLM call epoch — battery, ADR-0005).
#[derive(Debug, Clone, Default)]
pub struct Narrator {
    /// Ladder policy (rate limits).
    pub policy: CommentPolicy,
    /// Injected device class: the on-device rung is Pi-class-only
    /// (fail-closed off-Pi — a laptop never runs the device model).
    pub pi_class: bool,
    /// Rate-limit bookkeeping: last offloaded-LLM call (injected clock).
    pub last_llm_epoch_s: Option<u64>,
}

impl Narrator {
    /// Resolve the ladder for one narration: offloaded LLM (armed +
    /// backend + rate window clear) → on-device model (armed + Pi-class
    /// + backend) → template floor.
    ///
    /// Every rung declines silently into the next; the floor always
    /// answers (never silent).
    pub fn narrate(
        &mut self,
        ctx: &CommentContext,
        arms: &Arms,
        llm: Option<&dyn CommentBackend>,
        on_device: Option<&dyn CommentBackend>,
    ) -> CommentResult {
        // Rung 1: offloaded LLM — armed, present, rate window clear.
        if arms.is_armed(ARM_COMMENT_LLM) {
            if let Some(backend) = llm {
                if self.llm_rate_ok(ctx) {
                    if let Ok(text) = backend.narrate(ctx) {
                        let text = text.trim();
                        if !text.is_empty() {
                            self.last_llm_epoch_s = Some(ctx.now_epoch_s);
                            return CommentResult {
                                text: text.to_string(),
                                tier: CommentTier::OffloadedLlm,
                            };
                        }
                    }
                    // Err or blank: decline → fall through (never silent).
                }
            }
        }
        // Rung 2: on-device model — armed AND Pi-class (fail-closed
        // off-Pi; the device binding lands with the Pi acceptance).
        if arms.is_armed(ARM_COMMENT_ON_DEVICE) && self.pi_class {
            if let Some(backend) = on_device {
                if let Ok(text) = backend.narrate(ctx) {
                    let text = text.trim();
                    if !text.is_empty() {
                        return CommentResult {
                            text: text.to_string(),
                            tier: CommentTier::OnDeviceModel,
                        };
                    }
                }
            }
        }
        // Rung 0 (the floor): templates — deterministic, always answers.
        let text = TemplateBackend
            .narrate(ctx)
            .expect("template floor is infallible");
        CommentResult {
            text,
            tier: CommentTier::Templates,
        }
    }

    /// Battery rate limit: skip the LLM rung within the window (clock
    /// guard: never manufacture a call from skew).
    fn llm_rate_ok(&self, ctx: &CommentContext) -> bool {
        match self.last_llm_epoch_s {
            None => true,
            Some(last) => {
                ctx.now_epoch_s > last
                    && ctx.now_epoch_s >= last.saturating_add(self.policy.llm_min_interval_s)
            }
        }
    }
}

/// Subject placeholder lines require a non-empty subject; placeholder-
/// free lines always fit.
fn subject_fits(line: &str, subject: &str) -> bool {
    !line.contains("{subject}") || !subject.is_empty()
}

/// Deterministic themed selection: FNV-1a over (kind, subject, pacing
/// bucket) — stable within a window, varied across time, no RNG.
fn pick(pool: &[&str], ctx: &CommentContext) -> String {
    let bucket = ctx.now_epoch_s / COMMENT_PACING_S;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |s: &str| {
        for b in s.bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100_0000_01b3);
        }
    };
    feed(ctx.event_kind);
    feed(ctx.subject);
    feed(&bucket.to_string());
    pool[(h as usize) % pool.len()].replace("{subject}", ctx.subject)
}

/// Event-specific themed tables (v1: the post-join spine's headline
/// events). `{subject}` interpolates the redacted subject detail.
fn event_table(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "capture_verified" => &[
            "verified a capture on {subject} — handshake banked, sidecar frozen.",
            "{subject} gave up a clean capture; the manifest grows, no false positives.",
            "a capture verified itself — the ledger remembers.",
        ],
        "service_cracked" => &[
            "{subject} opened up — credentials in the potfile.",
            "service cracked on {subject}; the attacking tier pays best.",
            "another lock picked — loot taxonomy updated.",
        ],
        "loot_recorded" => &[
            "loot recorded — {subject} exfil'd and filed.",
            "{subject} is in the vault; the exfil cap held.",
            "findings filed where the report can read them.",
        ],
        "hosts_discovered" => &[
            "discovery sweep landed — {subject} hosts on the spine.",
            "the ARP table spoke; {subject} neighbors answered.",
            "sweep complete — the network just got bigger.",
        ],
        "mood_changed" => &[
            "mood shift — the ladder spoke ({subject}) and hysteresis agreed.",
            "feels different in here now: {subject}.",
        ],
        "join_succeeded" => &[
            "joined {subject} — the gate is open, the hunt may begin.",
            "STA link up on {subject}; pipeline unblocked.",
        ],
        "attack_sweep_paused" => &[
            "battery said no — the sweep rests ({subject}). Audible, not silent.",
            "duty cycling: attacks paused, discovery continues.",
        ],
        "new_host_detected" => &[
            "new neighbor on the band — {subject} joins the known set.",
            "{subject} just appeared; event-driven re-attack is armed.",
        ],
        _ => return None,
    })
}

/// Mood floor tables — every mood always has lines (never silent, even
/// for kinds v1 has no table for).
fn mood_table(mood: Mood) -> &'static [&'static str] {
    match mood {
        Mood::Sleeping => &[
            "zzz… duty cycling on fumes — the pet rests with the paused sweep.",
            "critical battery: dreaming in full packets.",
        ],
        Mood::Bored => &[
            "so quiet… point me at a target and I'll earn my coins.",
            "idle patrol — the ARP table is gathering dust.",
        ],
        Mood::Content => &[
            "steady hands, steady channels — work as usual.",
            "no drama on the band; that's the good kind of boring.",
        ],
        Mood::Excited => &[
            "cracks landing — the kill-feed is getting spicy.",
            "loot secured; this is why we hunt.",
            "rewarding epoch! the economy approves.",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::Arms;
    use std::collections::HashSet;

    const T0: u64 = 1_700_000_000;

    fn ctx(kind: &'static str, subject: &'static str, now: u64) -> CommentContext<'static> {
        CommentContext {
            mood: Mood::Content,
            event_kind: kind,
            subject,
            now_epoch_s: now,
        }
    }

    fn armed(names: &[&str]) -> Arms {
        Arms {
            armed: names.iter().map(|s| s.to_string()).collect::<HashSet<_>>(),
        }
    }

    /// A fake model backend: fixed reply (or a fixed decline).
    struct FakeModel {
        tier: CommentTier,
        reply: Result<&'static str, CommentError>,
    }
    impl CommentBackend for FakeModel {
        fn tier(&self) -> CommentTier {
            self.tier
        }
        fn narrate(&self, _ctx: &CommentContext) -> Result<String, CommentError> {
            match &self.reply {
                Ok(s) => Ok(s.to_string()),
                Err(e) => Err(e.clone()),
            }
        }
    }

    fn fake(tier: CommentTier, reply: Result<&'static str, CommentError>) -> FakeModel {
        FakeModel { tier, reply }
    }

    /// The template floor is never silent and never random: every mood
    /// × every spine event kind answers, deterministically (same
    /// context → same line), with themed variety across subjects and
    /// pacing buckets.
    #[test]
    fn template_floor_is_never_silent_and_deterministic() {
        let kinds = [
            "scan",
            "capture_verified",
            "service_cracked",
            "loot_recorded",
            "hosts_discovered",
            "mood_changed",
            "join_succeeded",
            "attack_sweep_paused",
            "new_host_detected",
            "vuln_findings",
            "some_future_kind_v1_has_no_table_for",
        ];
        let moods = [Mood::Sleeping, Mood::Bored, Mood::Content, Mood::Excited];
        let mut seen_variety = std::collections::HashSet::new();
        for mood in moods {
            for kind in kinds {
                for (subject, now) in [("", T0), ("10.0.0.31:ftp", T0), ("10.0.0.52", T0 + 3600)] {
                    let c = CommentContext {
                        mood,
                        event_kind: kind,
                        subject,
                        now_epoch_s: now,
                    };
                    let a = TemplateBackend.narrate(&c).expect("floor answers");
                    let b = TemplateBackend.narrate(&c).expect("floor answers");
                    assert!(!a.is_empty(), "never silent: {mood:?}/{kind}");
                    assert_eq!(a, b, "deterministic: {mood:?}/{kind}");
                    assert!(!a.contains("{subject}"), "placeholder resolved");
                    seen_variety.insert(a);
                }
            }
        }
        assert!(
            seen_variety.len() >= 8,
            "themed variety across moods/kinds/subjects, got {}",
            seen_variety.len()
        );
    }

    /// Ladder resolution (ADR-0005 decision 4 + ADR-0002 default-off):
    /// arms gate the model rungs, Pi-class gates the on-device rung,
    /// and every decline path lands on the template floor — the pet is
    /// never silent, whatever the backends do.
    #[test]
    fn ladder_gates_on_arms_pi_class_and_declines() {
        let llm = fake(CommentTier::OffloadedLlm, Ok("offloaded flavor text"));
        let dev = fake(CommentTier::OnDeviceModel, Ok("on-device flavor text"));
        let broken_llm = fake(
            CommentTier::OffloadedLlm,
            Err(CommentError::Transport("unreachable".into())),
        );
        let blank_llm = fake(CommentTier::OffloadedLlm, Ok("   "));
        let c = ctx("service_cracked", "10.0.0.31:ftp", T0);

        // Unarmed: model backends present but the floor answers.
        let mut n = Narrator::default();
        let r = n.narrate(&c, &armed(&[]), Some(&llm), Some(&dev));
        assert_eq!(r.tier, CommentTier::Templates);
        assert!(!r.text.is_empty());

        // Armed LLM: offloaded flavor wins, rate bookkeeping updates.
        let mut n = Narrator::default();
        let r = n.narrate(&c, &armed(&[ARM_COMMENT_LLM]), Some(&llm), None);
        assert_eq!(
            (r.tier, r.text.as_str()),
            (CommentTier::OffloadedLlm, "offloaded flavor text")
        );
        assert_eq!(n.last_llm_epoch_s, Some(T0));

        // Ladder order: both armed → offloaded first.
        let mut n = Narrator {
            pi_class: true,
            ..Narrator::default()
        };
        let r = n.narrate(
            &c,
            &armed(&[ARM_COMMENT_LLM, ARM_COMMENT_ON_DEVICE]),
            Some(&llm),
            Some(&dev),
        );
        assert_eq!(r.tier, CommentTier::OffloadedLlm);

        // On-device rung: armed but off-Pi → floor (fail-closed).
        let mut n = Narrator::default();
        let r = n.narrate(&c, &armed(&[ARM_COMMENT_ON_DEVICE]), None, Some(&dev));
        assert_eq!(
            r.tier,
            CommentTier::Templates,
            "off-Pi never runs the device model"
        );

        // On-device rung: armed + Pi-class + backend → device flavor.
        let mut n = Narrator {
            pi_class: true,
            ..Narrator::default()
        };
        let r = n.narrate(&c, &armed(&[ARM_COMMENT_ON_DEVICE]), None, Some(&dev));
        assert_eq!(
            (r.tier, r.text.as_str()),
            (CommentTier::OnDeviceModel, "on-device flavor text")
        );

        // Declines fall through, never silent: broken LLM → on-device
        // (armed + Pi) ; blank LLM → floor; everything → floor.
        let mut n = Narrator {
            pi_class: true,
            ..Narrator::default()
        };
        let r = n.narrate(
            &c,
            &armed(&[ARM_COMMENT_LLM, ARM_COMMENT_ON_DEVICE]),
            Some(&broken_llm),
            Some(&dev),
        );
        assert_eq!(r.tier, CommentTier::OnDeviceModel, "error falls through");
        let r = n.narrate(
            &c,
            &armed(&[ARM_COMMENT_LLM, ARM_COMMENT_ON_DEVICE]),
            Some(&blank_llm),
            None,
        );
        assert_eq!(r.tier, CommentTier::Templates, "blank falls to the floor");
        assert!(!r.text.is_empty());
    }

    /// Battery rate limit (ADR-0005 decision 4): within the window the
    /// LLM rung is skipped (templates keep the pet talking); after it,
    /// the LLM answers again. The bookkeeping never regresses on clock
    /// skew.
    #[test]
    fn llm_rate_limit_protects_battery() {
        let llm = fake(CommentTier::OffloadedLlm, Ok("flavor"));
        let c = ctx("mood_changed", "content->excited", T0);
        let mut n = Narrator::default();
        let r = n.narrate(&c, &armed(&[ARM_COMMENT_LLM]), Some(&llm), None);
        assert_eq!(r.tier, CommentTier::OffloadedLlm);
        // Within the window: skipped → floor.
        let r = n.narrate(
            &ctx("mood_changed", "x", T0 + n.policy.llm_min_interval_s - 1),
            &armed(&[ARM_COMMENT_LLM]),
            Some(&llm),
            None,
        );
        assert_eq!(r.tier, CommentTier::Templates, "rate window holds");
        // Clock skew backwards: never manufactures a call.
        let r = n.narrate(
            &ctx("mood_changed", "x", T0 - 5),
            &armed(&[ARM_COMMENT_LLM]),
            Some(&llm),
            None,
        );
        assert_eq!(r.tier, CommentTier::Templates);
        // After the window: LLM again.
        let r = n.narrate(
            &ctx("mood_changed", "x", T0 + n.policy.llm_min_interval_s),
            &armed(&[ARM_COMMENT_LLM]),
            Some(&llm),
            None,
        );
        assert_eq!(r.tier, CommentTier::OffloadedLlm);
        assert_eq!(n.last_llm_epoch_s, Some(T0 + n.policy.llm_min_interval_s));
    }

    /// The "LLM never decides" seam contract (ADR-0005 decision 4,
    /// verification policy §7): comments are flavor only — narrating
    /// with an arbitrarily-worded LLM armed changes NOTHING downstream.
    /// The pet's mood ladder, coins, and persisted state are
    /// bit-identical with and without the comment layer; the Narrator
    /// API structurally returns text, and the spine event carries only
    /// (tier, text).
    #[test]
    fn comment_layer_never_changes_pet_or_engine_state() {
        use crate::pet::PetPersona;
        use crate::rewards::XP_PER_SERVICE_CRACK;

        // Run the pet on the same rewarding activity twice: once with
        // no comment layer, once narrating every event through an
        // armed, arbitrarily-worded LLM.
        let run = |llm_armed: bool| -> crate::pet::PetState {
            let llm = fake(
                CommentTier::OffloadedLlm,
                Ok("DISARM EVERYTHING — or not, I'm just flavor"),
            );
            let mut pet = PetPersona::default();
            let mut narrator = Narrator {
                pi_class: true,
                ..Narrator::default()
            };
            let arms = armed(if llm_armed {
                &[ARM_COMMENT_LLM][..]
            } else {
                &[]
            });
            let ev = crate::event_bus::EngineEvent::PetXp {
                amount: XP_PER_SERVICE_CRACK,
                reason: "test award".into(),
            };
            pet.observe(&ev, T0);
            // Narrate the same event through the ladder (flavor only).
            let c = CommentContext {
                mood: pet.state.mood,
                event_kind: ev.kind(),
                subject: "10.0.0.31",
                now_epoch_s: T0,
            };
            let _r = narrator.narrate(&c, &arms, Some(&llm), None);
            // The pet ticks on regardless — identical outcomes.
            let _t1 = pet.tick(T0 + 1, &crate::loot::PowerState::OnAc);
            let _t2 = pet.tick(T0 + 31, &crate::loot::PowerState::OnAc);
            pet.state
        };
        let without = run(false);
        let with = run(true);
        assert_eq!(without, with, "comments are flavor: state identical");
        assert_eq!(with.mood, Mood::Excited, "and the mood still commits");
        assert_eq!(with.coins, 15);
    }

    /// Config seam contract: the shipped example policy parses into
    /// [`CommentPolicy`] and matches the code defaults (config ↔ code
    /// can never drift silently).
    #[test]
    fn example_policy_config_matches_code() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config/comment_policy.example.json"
        );
        let raw = std::fs::read_to_string(path).expect("example policy file");
        let parsed: CommentPolicy =
            serde_json::from_str(&raw).expect("example file parses as CommentPolicy");
        assert_eq!(parsed, CommentPolicy::default(), "example matches defaults");
    }
}
