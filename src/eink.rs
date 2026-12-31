//! E-ink face service (PROJECT_PLAN §8.7/§9-M4, parity row 12):
//! driver-normalized pet face rendering.
//!
//! The §8.7 seam is *pet state → face*: [`render`] is pure and
//! deterministic (the mood ladder's expression, the economy's numbers,
//! and — when the duty loop supplies one — the pause-reason line, so
//! duty cycling is visible, never mysterious). The panel itself sits
//! behind the [`EinkDriver`] trait — the display-side analog of the
//! radio/discovery/join seams: the device binds the target e-ink HAT
//! behind it (pi acceptance), host tests use `sim::FakeEinkSurface`.
//! Rendering never touches pet state (the face is a projection), and
//! driver errors are fail-closed values — the pet's history is never
//! lost to a sick panel.

use serde::{Deserialize, Serialize};

use crate::pet::{Mood, PetState};

/// The face's expression — 1:1 with the mood ladder (derived, never
/// chosen: ADR-0005 decision 5 applies to the face too).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expression {
    Sleeping,
    Bored,
    Content,
    Excited,
}

impl From<Mood> for Expression {
    fn from(mood: Mood) -> Self {
        match mood {
            Mood::Sleeping => Expression::Sleeping,
            Mood::Bored => Expression::Bored,
            Mood::Content => Expression::Content,
            Mood::Excited => Expression::Excited,
        }
    }
}

/// The rendered face: expression glyph + short status lines. Lines are
/// kept short for constrained monochrome panels (driver-normalized:
/// the device binding trims/wraps to the actual HAT geometry).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Face {
    pub expression: Expression,
    pub lines: Vec<String>,
}

/// Rendering input — the §8.7 pet state plus the reward book (xp lives
/// in the reward ledger's bookkeeping, not the pet state) and an
/// optional duty status line (pause reasons, §9-M4).
#[derive(Debug, Clone)]
pub struct FaceContext<'a> {
    pub mood: Mood,
    pub coins: i64,
    pub xp: i64,
    /// The duty loop's current status (e.g. an `AttackSweepPaused`
    /// reason); `None` = working normally.
    pub status: Option<&'a str>,
}

impl<'a> FaceContext<'a> {
    /// The §8.7 seam: pet state → rendering context. `xp` comes from
    /// the reward ledger's book; `status` from the duty loop.
    pub fn from_pet(state: &'a PetState, xp: i64, status: Option<&'a str>) -> Self {
        FaceContext {
            mood: state.mood,
            coins: state.coins,
            xp,
            status,
        }
    }
}

/// The expression glyph — plain ASCII (driver-normalized: renders on
/// any monochrome panel), original wording.
fn glyph(expression: Expression) -> &'static str {
    match expression {
        Expression::Sleeping => "( -_- ) zZ",
        Expression::Bored => "( o_o ) ..",
        Expression::Content => "( ^_^ )",
        Expression::Excited => "( ^o^ ) !!",
    }
}

/// Pure rendering: pet state → face. Deterministic — the same context
/// always yields the same face (the contract the fake surface and the
/// device binding both rely on).
pub fn render(ctx: &FaceContext) -> Face {
    let expression = Expression::from(ctx.mood);
    let mut lines = vec![
        glyph(expression).to_string(),
        format!("xp {} coins {}", ctx.xp, ctx.coins),
    ];
    match ctx.status {
        Some(s) => lines.push(s.to_string()),
        None => lines.push(format!("mood: {}", serde_variant(expression))),
    }
    Face { expression, lines }
}

/// The expression's wire name (serde tag) — keeps the status line and
/// the JSONL surfaces in one vocabulary.
fn serde_variant(expression: Expression) -> &'static str {
    match expression {
        Expression::Sleeping => "sleeping",
        Expression::Bored => "bored",
        Expression::Content => "content",
        Expression::Excited => "excited",
    }
}

/// Fail-closed driver error: a sick panel is a value the duty loop
/// handles (log + retry next tick), never a panic — and rendering is
/// pure, so the pet's history is never lost to the display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EinkError {
    Unavailable(String),
}

/// The driver-normalized e-ink surface (the display-side analog of
/// [`crate::radio::RadioDriver`]/[`crate::discovery::DiscoveryDriver`]/
/// [`crate::join::JoinDriver`]): the device binds the target HAT behind
/// this trait; host tests use `sim::FakeEinkSurface`.
pub trait EinkDriver {
    /// Push one rendered frame to the panel.
    fn render(&mut self, face: &Face) -> Result<(), EinkError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pet::{MoodTransition, PetPersona};
    use crate::rewards::XP_PER_SERVICE_CRACK;
    use crate::sim::FakeEinkSurface;

    const T0: u64 = 1_700_000_000;

    /// The §8.7 contract seam (verification policy §7): pet state →
    /// face. The projection is exact — expression mirrors the mood
    /// 1:1, the economy's numbers ride verbatim, and a supplied duty
    /// status (pause reason) surfaces as its own line (§9-M4: duty
    /// cycling is visible, never mysterious).
    #[test]
    fn pet_state_renders_to_face() {
        // Derive a real pet state through the §8.7 persona (not a
        // hand-built struct): the seam consumes what producers make.
        let mut pet = PetPersona::default();
        pet.observe(
            &crate::event_bus::EngineEvent::PetXp {
                amount: XP_PER_SERVICE_CRACK,
                reason: "test award".into(),
            },
            T0,
        );
        assert!(
            pet.tick(T0 + 31, &crate::loot::PowerState::OnAc).is_none(),
            "pending, not committed"
        );
        let transition: Option<MoodTransition> = pet.tick(T0 + 62, &crate::loot::PowerState::OnAc);
        assert_eq!(
            transition.map(|t| t.to),
            Some(Mood::Excited),
            "precondition: the pet is genuinely excited (hysteresis window honored)"
        );

        // Every mood maps 1:1 to an expression, economy rides verbatim.
        for mood in [Mood::Sleeping, Mood::Bored, Mood::Content, Mood::Excited] {
            let state = crate::pet::PetState {
                mood,
                coins: 45,
                ..crate::pet::PetState::default()
            };
            let ctx = FaceContext::from_pet(&state, 450, None);
            let face = render(&ctx);
            assert_eq!(face.expression, Expression::from(mood));
            assert_eq!(face.lines[0], glyph(Expression::from(mood)));
            assert_eq!(face.lines[1], "xp 450 coins 45");
            assert_eq!(
                face.lines[2],
                format!("mood: {}", serde_variant(Expression::from(mood)))
            );
        }

        // The derived excited pet renders as excited, with its own
        // bookkeeping (coins from the economy, xp from the ledger).
        let ctx = FaceContext::from_pet(&pet.state, 450, None);
        let face = render(&ctx);
        assert_eq!(face.expression, Expression::Excited);
        assert_eq!(face.lines[1], "xp 450 coins 15");
    }

    /// Duty status surfaces (pause reasons + duty cycling, §9-M4): a
    /// supplied status replaces the mood line — the face shows *why*
    /// the pet is what it is.
    #[test]
    fn status_line_surfaces_pause_reasons() {
        let state = crate::pet::PetState {
            mood: Mood::Sleeping,
            coins: 0,
            ..crate::pet::PetState::default()
        };
        let ctx = FaceContext::from_pet(&state, 0, Some("attack sweep paused: critical battery"));
        let face = render(&ctx);
        assert_eq!(face.expression, Expression::Sleeping);
        assert!(
            face.lines
                .contains(&"attack sweep paused: critical battery".to_string()),
            "the pause reason is visible: {:?}",
            face.lines
        );
    }

    /// The face rides the JSONL surfaces (audit/web/§8.8 artifacts):
    /// typed round-trip, exact.
    #[test]
    fn face_serde_roundtrip() {
        let ctx = FaceContext {
            mood: Mood::Content,
            coins: 7,
            xp: 100,
            status: None,
        };
        let face = render(&ctx);
        let json = serde_json::to_string(&face).expect("serialize");
        let back: Face = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, face);
    }

    /// The driver seam (verification policy §7): rendered faces reach
    /// the surface byte-identically — and a broken panel fails closed
    /// (an `Err` value the duty loop handles; the frame log never
    /// records a partial).
    #[test]
    fn driver_seam_receives_faces_byte_identical() {
        let ctx = FaceContext {
            mood: Mood::Excited,
            coins: 15,
            xp: 450,
            status: None,
        };
        let face = render(&ctx);
        let mut surface = FakeEinkSurface::new();
        surface.render(&face).expect("panel up");
        surface.render(&face).expect("panel up");
        assert_eq!(surface.frames.len(), 2);
        assert_eq!(surface.frames[0], face, "frames are byte-identical");
        assert_eq!(surface.frames[1], face);

        // Broken panel: fail-closed, nothing recorded.
        let mut broken = FakeEinkSurface::with_broken();
        let err = broken.render(&face).expect_err("fail closed");
        assert_eq!(err, EinkError::Unavailable("panel down".into()));
        assert!(broken.frames.is_empty(), "no partial frames");
    }
}
