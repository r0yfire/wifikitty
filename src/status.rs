//! The web/maintenance UI data surface (§8.6/§9-M5).
//!
//! The maintenance UI reads ONE typed projection of the books:
//! [`StatusDoc`] — join status, arms, counters, pet mood, pause
//! reason, and the redacted audit tail. Identity/observability only
//! (§8.6 secrets hygiene): no credentials exist in any input — the
//! state/join/pet books are credential-free by construction and the
//! audit ring is redacted on write — and the provision book
//! contributes only the `provisioned` flag, never its contents
//! (pinned by `status_doc_never_echoes_secrets`).
//!
//! The device serves the doc as JSON (or the minimal HTML page
//! [`render_status_page`]); the real web UI is a presentation layer
//! over this contract — the same discipline as every other seam:
//! the logic is host-proven, the binding lands on device.

use serde::{Deserialize, Serialize};

use crate::join::{JoinState, LinkMode};
use crate::pet::{Mood, PetState};
use crate::state_store::StateStore;

/// The maintenance UI's data contract (§9-M5): one typed projection
/// of the §8.8 books. Fail-closed collection — a corrupt book is an
/// error, never a guessed status; missing books are first boot (the
/// doc still renders, with zeroed observability).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusDoc {
    /// The STA link is up (the orchestrator's gate precondition).
    pub joined: bool,
    /// The connected SSID (identity; `None` while down/portal).
    pub ssid: Option<String>,
    /// The captive portal is the active link mode (§8.6 fallback).
    pub portal_mode: bool,
    /// Whether a provision book exists (§8.6 — first boot vs provisioned).
    pub provisioned: bool,
    /// Sorted snapshot of the armed arms (ADR-0002 observability).
    pub arms: Vec<String>,
    /// Service credentials cracked so far (count only — never values).
    pub cracked_count: usize,
    /// Pet XP earned so far.
    pub xp: i32,
    /// The committed pet mood (§8.7 — derived, deterministic).
    pub mood: Mood,
    /// Why the decider parked work (§8.8 pause-reasons), if any.
    pub pause_reason: Option<String>,
    /// The last audit-ring lines (redacted on disk — safe to serve).
    pub audit_tail: Vec<serde_json::Value>,
}

impl StatusDoc {
    /// Project the §8.8 books into the UI contract. `audit_tail` caps
    /// how many (redacted) log lines the doc carries.
    pub fn collect(
        store: &StateStore,
        join: &JoinState,
        pet: &PetState,
        audit_tail: usize,
    ) -> Result<Self, String> {
        let engine = store.load_state()?;
        let mut arms = engine.as_ref().map(|s| s.arms.clone()).unwrap_or_default();
        arms.sort(); // deterministic presentation
        Ok(StatusDoc {
            joined: join.is_joined(),
            ssid: join.ssid.clone(),
            portal_mode: join.mode == LinkMode::Portal,
            provisioned: store.load_provision()?.is_some(),
            arms,
            cracked_count: engine.as_ref().map_or(0, |s| s.cracked_count),
            xp: engine.as_ref().map_or(0, |s| s.xp),
            mood: pet.mood,
            pause_reason: engine.as_ref().and_then(|s| s.pause_reason.clone()),
            audit_tail: store.audit_tail(audit_tail)?,
        })
    }

    /// The JSON the device serves (the UI contract's wire form).
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| format!("status serialize: {e}"))
    }
}

/// Render the maintenance status page (§9-M5). Pure + deterministic:
/// join status, arms, counters, mood, pause reason, and the audit
/// tail — the same identity-only projection [`StatusDoc::to_json`]
/// serves. The device may present either; neither leaks a secret
/// (the doc's inputs carry none).
pub fn render_status_page(doc: &StatusDoc) -> String {
    let mut html = String::new();
    html.push_str("<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>wifikitty status</title></head>\n<body>\n");
    html.push_str("<h1>wifikitty status</h1>\n");
    let link = if doc.portal_mode {
        "portal".to_string()
    } else if doc.joined {
        format!("joined ({})", doc.ssid.as_deref().unwrap_or("?"))
    } else {
        "down".to_string()
    };
    html.push_str(&format!("<p>link: {link}</p>\n"));
    html.push_str(&format!(
        "<p>provisioned: {} | arms: {} | cracked: {} | xp: {} | mood: {:?}{}</p>\n",
        doc.provisioned,
        doc.arms.join(", "),
        doc.cracked_count,
        doc.xp,
        doc.mood,
        doc.pause_reason
            .as_ref()
            .map(|r| format!(" | paused: {r}"))
            .unwrap_or_default()
    ));
    if !doc.audit_tail.is_empty() {
        html.push_str("<h2>audit tail (redacted)</h2>\n<pre>\n");
        for line in &doc.audit_tail {
            html.push_str(&line.to_string());
            html.push('\n');
        }
        html.push_str("</pre>\n");
    }
    html.push_str("</body>\n</html>\n");
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_bus::EngineEvent;
    use crate::state_store::ENGINE_STATE_VERSION;

    fn temp_root(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wifikitty-status-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    /// The UI contract (§9-M5): [`StatusDoc`] projects every book
    /// faithfully (join, arms, counters, mood, pause, audit tail cap)
    /// and round-trips through its JSON wire form.
    #[test]
    fn status_doc_projects_the_books() {
        let root = temp_root("project");
        let store = StateStore::new(&root);
        // The state book: arms snapshot + counters + a pause reason.
        let state = crate::state_store::EngineState {
            version: ENGINE_STATE_VERSION,
            arms: vec!["deauth".into(), "assoc".into()],
            pause_reason: Some("battery critical".into()),
            updated_epoch_s: 1_700_000_000,
            xp: 450,
            cracked_count: 3,
        };
        store.save_state(&state).expect("save state");
        // The provision book: exists → `provisioned: true` (contents
        // never projected).
        store
            .save_provision(&crate::provision::ProvisionConfig {
                wifi: vec![crate::provision::SavedNetwork {
                    ssid: "mesh-home".into(),
                    credential: "pw-mesh-home".into(),
                    open: false,
                }],
                ..Default::default()
            })
            .expect("save provision");
        // The audit ring: five events; the tail carries the last three.
        let events = [
            EngineEvent::Scan { aps: 1 },
            EngineEvent::Scan { aps: 2 },
            EngineEvent::Scan { aps: 3 },
            EngineEvent::Scan { aps: 4 },
            EngineEvent::Scan { aps: 5 },
        ];
        for ev in &events {
            store.audit(ev).expect("audit");
        }

        let join = JoinState::joined("mesh-home");
        let pet = PetState {
            mood: Mood::Excited,
            ..Default::default()
        };
        let doc = StatusDoc::collect(&store, &join, &pet, 3).expect("collect");
        assert!(doc.joined);
        assert_eq!(doc.ssid.as_deref(), Some("mesh-home"));
        assert!(!doc.portal_mode);
        assert!(doc.provisioned);
        assert_eq!(
            doc.arms,
            vec!["assoc".to_string(), "deauth".to_string()],
            "sorted"
        );
        assert_eq!(doc.cracked_count, 3);
        assert_eq!(doc.xp, 450);
        assert_eq!(doc.mood, Mood::Excited);
        assert_eq!(doc.pause_reason.as_deref(), Some("battery critical"));
        assert_eq!(doc.audit_tail.len(), 3, "the tail is capped");
        // The wire form round-trips.
        let json = doc.to_json().expect("json");
        let back: StatusDoc = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back, doc);
        std::fs::remove_dir_all(&root).ok();
    }

    /// §8.6 secrets hygiene on the served surface: the status doc and
    /// page never echo the provision book's secrets (the credential
    /// and backend key are absent from every byte the UI serves),
    /// first boot renders cleanly, and a corrupt book fails closed.
    #[test]
    fn status_doc_never_echoes_secrets() {
        let root = temp_root("secrets");
        let store = StateStore::new(&root);
        store
            .save_provision(&crate::provision::ProvisionConfig {
                wifi: vec![crate::provision::SavedNetwork {
                    ssid: "mesh-home".into(),
                    credential: "pw-mesh-home".into(),
                    open: false,
                }],
                crack_backend_key: Some("wpa-sec-key".into()),
                webhook_url: Some("https://example.invalid/hook".into()),
                ..Default::default()
            })
            .expect("save provision");
        let join = JoinState::default();
        let pet = PetState::default();
        let doc = StatusDoc::collect(&store, &join, &pet, 10).expect("collect");
        assert!(doc.provisioned, "the flag projects, the contents do not");
        let json = doc.to_json().expect("json");
        let page = render_status_page(&doc);
        for secret in ["pw-mesh-home", "wpa-sec-key", "example.invalid"] {
            assert!(!json.contains(secret), "the JSON surface leaked {secret:?}");
            assert!(!page.contains(secret), "the page surface leaked {secret:?}");
        }
        // The page carries the identity projection.
        assert!(page.contains("link: down"), "{}", page);
        assert!(page.contains("provisioned: true"));

        // First boot (empty root): the doc renders, zeroed + unprovisioned.
        let empty_root = temp_root("first-boot");
        let empty_store = StateStore::new(&empty_root);
        let doc = StatusDoc::collect(
            &empty_store,
            &JoinState::default(),
            &PetState::default(),
            10,
        )
        .expect("first boot");
        assert!(!doc.joined && !doc.provisioned && doc.arms.is_empty());
        assert!(doc.audit_tail.is_empty());
        assert!(render_status_page(&doc).contains("link: down"));
        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_dir_all(&empty_root).ok();
    }

    /// Fail-closed collection (§8.8 discipline on the UI seam): a
    /// corrupt state book or a malformed audit line is an error, never
    /// a guessed status.
    #[test]
    fn status_collection_fails_closed_on_corrupt_books() {
        let root = temp_root("corrupt");
        let store = StateStore::new(&root);
        std::fs::create_dir_all(root.join("state")).expect("state dir");
        std::fs::write(store.state_path(), "{not json").expect("corrupt");
        let err = StatusDoc::collect(&store, &JoinState::default(), &PetState::default(), 10)
            .expect_err("corrupt state");
        assert!(err.contains("state parse"), "{err}");

        // A malformed audit line violates the ring's contract: the
        // tail fails closed too.
        let root2 = temp_root("corrupt-audit");
        let store2 = StateStore::new(&root2);
        store2.audit(&EngineEvent::Scan { aps: 1 }).expect("audit");
        std::fs::write(store2.audit_path(), "{broken\n").expect("corrupt");
        assert!(
            StatusDoc::collect(&store2, &JoinState::default(), &PetState::default(), 10).is_err(),
            "malformed audit tail"
        );
        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_dir_all(&root2).ok();
    }
}
