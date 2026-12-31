//! Core event bus (PROJECT_PLAN §8.1 `core/event_bus`).
//!
//! Typed engine events are the spine: producers (sim harness, orchestrator,
//! drivers) publish; surfaces (reward ledger, pet state, state store,
//! e-ink, webhooks) are **observers, never control flow** — sinks receive
//! `&EngineEvent` and cannot mutate the log or steer the engine. The event
//! shape is stable across the JSONL surfaces (`wifikitty sim`, `engine`
//! demos, audit log): `{"event": "<snake_case>", ...}`.

use std::fmt;

use serde::Serialize;

/// Every typed event the engine spine emits (§8.1). Serialization is the
/// public contract: variant names + fields are what every consumer (Rust
/// sinks, JSONL stdout, audit log) reads.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EngineEvent {
    Scan {
        aps: usize,
    },
    /// Pre-scan gate skip (§8.3, pwnagotchi-zero): the BSS is hot on the
    /// decaying blacklist, so no lever is spent until strikes decay.
    /// Client-less BSSes are no longer skipped here — the gate escalates
    /// them to the client-free PMKID-solicitation lever instead.
    SkippedBlacklisted {
        bssid: String,
    },
    /// Skip-captured targeting policy (§8.5): the BSS already has verified
    /// material in flight (submitted) or cracked — levers are never spent
    /// on it again, across epochs and across restarts.
    SkippedAlreadyCaptured {
        bssid: String,
    },
    /// Never-captured backoff (§8.5, wifi-sapper ADR-0061 pattern): the
    /// BSS has resisted capture repeatedly; retry delays grow (capped) so
    /// levers go where captures happen — strategic patience layered over
    /// the tactical decaying blacklist.
    SkippedBackoff {
        bssid: String,
    },
    LeverSelected {
        bssid: String,
        lever: &'static str,
    },
    DispatchDenied {
        action: String,
        reason: String,
    },
    CaptureVerified {
        bssid: String,
        quality: &'static str,
    },
    /// Evidence failed verified acceptance (§8.3): rejected before the
    /// manifest — no false-positive reward.
    CaptureRejected {
        bssid: String,
    },
    ManifestAppended {
        bssid: String,
    },
    Submitted {
        bssid: String,
    },
    /// Reverify started (§8.5, wifi-sapper rotated-PSK pattern): a
    /// cracked target's reverify interval elapsed — it is re-levered to
    /// detect PSK rotation. The row goes back in flight; a failed
    /// reverify restores it (a crack is never lost to one bad capture).
    ReverifyStarted {
        bssid: String,
    },
    /// PSK rotation confirmed: a reverify crack produced a PSK differing
    /// from the stored one. Secrets hygiene: the event carries no PSK —
    /// the manifest stores it and the audit path redacts it.
    PskRotated {
        bssid: String,
    },
    CrackSync {
        bssid: String,
        cracked: bool,
        /// Which crack-sync backend produced this result (§8.5:
        /// "wpa-sec" | "potfile" | "manual" | …) — provenance for the
        /// reward loop and the audit trail.
        backend: String,
    },
    Reward {
        bssid: String,
        delta: i32,
    },
    PetXp {
        amount: i32,
        reason: String,
    },
    // --- join-driver / provisioning seam (§8.1/§8.6, Ragnar wifi_manager
    // pattern): the managed STA link the post-join loop depends on ---
    /// A STA join attempt started (the supervisor spent an attempt).
    JoinStarted {
        ssid: String,
    },
    /// The STA link is up — the post-join loop is unblocked.
    JoinSucceeded {
        ssid: String,
    },
    /// A join attempt failed: the strike counter grew (budget → portal
    /// fallback, §8.6).
    JoinFailed {
        ssid: String,
        strikes: u32,
    },
    /// The link dropped without a join attempt (lost network).
    JoinLost {
        ssid: String,
    },
    /// Captive-portal (AP) mode is up: provisioning fallback after the
    /// join budget was exhausted (or first boot with no saved network).
    PortalActivated {
        reason: String,
    },
    /// The operator re-provisioned an SSID through the portal: new
    /// credentials, strike budget reset — auto-rejoin follows.
    Reprovisioned {
        ssid: String,
    },
    /// The post-join orchestrator ran while the STA link was down
    /// (parity row 1: Bjorn's `is_wifi_connected()` gate) — nothing
    /// downstream may run without a join.
    JoinGateBlocked {
        reason: String,
    },
    /// The battery gate paused the armed attack sweep (§9-M3 exit:
    /// "retry-delay respecting battery"): critical battery pauses
    /// attacks entirely — discovery/identify still run, the pause is
    /// auditable, never silent.
    AttackSweepPaused {
        reason: String,
    },
    // --- post-join network attack pipeline (docs/bjorn-parity.md) ---
    /// New-host detection (§8.4, Ragnar pattern): the known-IP set saw
    /// an IP for the first time — event-driven re-attack trigger.
    NewHostDetected {
        ip: String,
    },
    HostsDiscovered {
        hosts: usize,
    },
    VulnFindings {
        host: String,
        count: u32,
    },
    ServiceCracked {
        host: String,
        service: &'static str,
    },
    LootRecorded {
        path: String,
        bytes: u64,
    },
    /// The pet's mood changed (§8.7/§9-M4): the duty loop publishes
    /// committed transitions (hysteresis-gated, ADR-0005 — mood is
    /// derived, never chosen) — mood is auditable, never silent.
    MoodChanged {
        from: crate::pet::Mood,
        to: crate::pet::Mood,
        reason: String,
    },
    /// A comment was posted (§8.7/§9-M4): the duty loop publishes every
    /// narration — template or model tier (ADR-0005 decision 4) — so
    /// the pet is audibly alive, never silent. Flavor only: the event
    /// carries text + tier, and nothing downstream reads it as a
    /// decision.
    CommentPosted {
        tier: crate::comment::CommentTier,
        text: String,
    },
}

impl EngineEvent {
    /// Stable snake-case event name (audit/consumer routing key). Mirrors
    /// the serde tag exactly — pinned by `event_jsonl_contract`.
    pub fn kind(&self) -> &'static str {
        match self {
            EngineEvent::Scan { .. } => "scan",
            EngineEvent::SkippedBlacklisted { .. } => "skipped_blacklisted",
            EngineEvent::SkippedAlreadyCaptured { .. } => "skipped_already_captured",
            EngineEvent::SkippedBackoff { .. } => "skipped_backoff",
            EngineEvent::LeverSelected { .. } => "lever_selected",
            EngineEvent::DispatchDenied { .. } => "dispatch_denied",
            EngineEvent::CaptureVerified { .. } => "capture_verified",
            EngineEvent::CaptureRejected { .. } => "capture_rejected",
            EngineEvent::ManifestAppended { .. } => "manifest_appended",
            EngineEvent::Submitted { .. } => "submitted",
            EngineEvent::ReverifyStarted { .. } => "reverify_started",
            EngineEvent::PskRotated { .. } => "psk_rotated",
            EngineEvent::CrackSync { .. } => "crack_sync",
            EngineEvent::Reward { .. } => "reward",
            EngineEvent::PetXp { .. } => "pet_xp",
            EngineEvent::JoinStarted { .. } => "join_started",
            EngineEvent::JoinSucceeded { .. } => "join_succeeded",
            EngineEvent::JoinFailed { .. } => "join_failed",
            EngineEvent::JoinLost { .. } => "join_lost",
            EngineEvent::PortalActivated { .. } => "portal_activated",
            EngineEvent::Reprovisioned { .. } => "reprovisioned",
            EngineEvent::JoinGateBlocked { .. } => "join_gate_blocked",
            EngineEvent::AttackSweepPaused { .. } => "attack_sweep_paused",
            EngineEvent::NewHostDetected { .. } => "new_host_detected",
            EngineEvent::HostsDiscovered { .. } => "hosts_discovered",
            EngineEvent::VulnFindings { .. } => "vuln_findings",
            EngineEvent::ServiceCracked { .. } => "service_cracked",
            EngineEvent::LootRecorded { .. } => "loot_recorded",
            EngineEvent::MoodChanged { .. } => "mood_changed",
            EngineEvent::CommentPosted { .. } => "comment_posted",
        }
    }

    /// JSONL line for this event (stdout demos, audit log).
    pub fn to_jsonl(&self) -> String {
        serde_json::to_string(self).expect("event serialization is infallible")
    }
}

/// The typed event bus: an ordered log plus read-only observer sinks.
///
/// Control-flow guarantee (§8.1): sinks are `FnMut(&EngineEvent)` — they
/// observe every event exactly once, in publish order, and structurally
/// cannot alter the log, reject events, or feed back into the producer.
/// An observer sink (§8.1): receives every event published after
/// registration, in order, read-only — `&EngineEvent` is the structural
/// guarantee that surfaces never become control flow.
pub type Sink = Box<dyn FnMut(&EngineEvent) + Send>;

#[derive(Default)]
pub struct EventBus {
    events: Vec<EngineEvent>,
    sinks: Vec<Sink>,
}

impl fmt::Debug for EventBus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventBus")
            .field("events", &self.events)
            .field("sinks", &self.sinks.len())
            .finish()
    }
}

impl EventBus {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an observer (reward ledger, pet state, state store audit,
    /// e-ink/webhook surface...). Called for every event published after
    /// registration, in order.
    pub fn subscribe(&mut self, sink: impl FnMut(&EngineEvent) + Send + 'static) {
        self.sinks.push(Box::new(sink));
    }

    /// Number of attached observers. The §9-M1 headless exit criterion is
    /// proven by running the full engine with this at `0`: surfaces are
    /// strictly optional consumers (§8.1).
    pub fn subscriber_count(&self) -> usize {
        self.sinks.len()
    }

    /// Publish one event: append to the log, then notify observers. The
    /// log is authoritative even if a sink panics-free does nothing.
    pub fn publish(&mut self, event: EngineEvent) {
        for sink in &mut self.sinks {
            sink(&event);
        }
        self.events.push(event);
    }

    /// The full ordered event log (the durable spine record).
    pub fn events(&self) -> &[EngineEvent] {
        &self.events
    }

    /// Events published at indices `from..` (incremental consumers, e.g.
    /// the state store's audit writer).
    pub fn events_since(&self, from: usize) -> &[EngineEvent] {
        self.events.get(from..).unwrap_or(&[])
    }

    /// Whole log as JSONL lines (CLI demos, webhook replay).
    pub fn to_jsonl(&self) -> String {
        self.events
            .iter()
            .map(|e| e.to_jsonl())
            .collect::<Vec<_>>()
            .join("\n")
            + if self.events.is_empty() { "" } else { "\n" }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// §8.1 contract: observers receive every event, in publish order,
    /// with full fidelity (the reward/pet/state consumer wiring).
    #[test]
    fn observers_receive_every_event_in_order() {
        let mut bus = EventBus::new();
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
        let sink_log = seen.clone();
        bus.subscribe(move |ev: &EngineEvent| {
            sink_log.lock().unwrap().push(ev.kind().to_string());
        });
        bus.publish(EngineEvent::Scan { aps: 3 });
        bus.publish(EngineEvent::PetXp {
            amount: 150,
            reason: "service credential cracked: ssh@10.0.0.52".into(),
        });
        bus.publish(EngineEvent::LootRecorded {
            path: "/loot/data_stolen/ssh@10.0.0.52".into(),
            bytes: 64,
        });
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["scan", "pet_xp", "loot_recorded"]
        );
        // The log matches what observers saw.
        assert_eq!(bus.events().len(), 3);
        assert_eq!(
            bus.events()[1],
            EngineEvent::PetXp {
                amount: 150,
                reason: "service credential cracked: ssh@10.0.0.52".into()
            }
        );
    }

    /// §8.1 contract: surfaces are observers, never control flow — a bus
    /// with observers attached produces a byte-identical log to the same
    /// producer run with no observers (and sinks cannot mutate events).
    #[test]
    fn observers_never_change_control_flow() {
        fn produce(bus: &mut EventBus) {
            bus.publish(EngineEvent::Scan { aps: 2 });
            bus.publish(EngineEvent::DispatchDenied {
                action: "attack.bruteforce_ssh".into(),
                reason: "requires arm `join_attack`".into(),
            });
            bus.publish(EngineEvent::CaptureVerified {
                bssid: "02:aa:bb:00:00:01".into(),
                quality: "eapol",
            });
        }
        let mut plain = EventBus::new();
        produce(&mut plain);

        let mut observed = EventBus::new();
        // A hostile-ish observer: counts, logs, and tries everything an
        // observer can do — which is nothing to the log.
        let counter = Arc::new(Mutex::new(0u32));
        let c = counter.clone();
        observed.subscribe(move |_ev| {
            *c.lock().unwrap() += 1;
        });
        produce(&mut observed);

        assert_eq!(*counter.lock().unwrap(), 3);
        assert_eq!(
            plain.to_jsonl(),
            observed.to_jsonl(),
            "observer attachment must not perturb the event log"
        );
    }

    /// The JSONL surface contract: tagged snake-case events round-trip
    /// through the exact lines CLI demos and the audit log emit.
    #[test]
    fn event_jsonl_contract() {
        let ev = EngineEvent::CaptureVerified {
            bssid: "02:aa:bb:00:00:02".into(),
            quality: "pmkid",
        };
        let line = ev.to_jsonl();
        assert_eq!(
            line,
            r#"{"event":"capture_verified","bssid":"02:aa:bb:00:00:02","quality":"pmkid"}"#
        );
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSONL");
        assert_eq!(parsed["event"], "capture_verified");
        assert_eq!(parsed["quality"], "pmkid");

        let mut bus = EventBus::new();
        bus.publish(ev);
        bus.publish(EngineEvent::Scan { aps: 0 });
        assert_eq!(
            bus.to_jsonl(),
            line + "\n" + r#"{"event":"scan","aps":0}"# + "\n"
        );
    }

    /// `kind()` (consumer routing) must never drift from the serde tag
    /// (the wire contract): one representative per variant, both checked.
    #[test]
    fn kind_matches_serde_tag_for_every_variant() {
        let samples = vec![
            EngineEvent::Scan { aps: 0 },
            EngineEvent::SkippedBlacklisted { bssid: "b".into() },
            EngineEvent::SkippedAlreadyCaptured { bssid: "b".into() },
            EngineEvent::SkippedBackoff { bssid: "b".into() },
            EngineEvent::LeverSelected {
                bssid: "b".into(),
                lever: "passive",
            },
            EngineEvent::DispatchDenied {
                action: "a".into(),
                reason: "r".into(),
            },
            EngineEvent::CaptureVerified {
                bssid: "b".into(),
                quality: "pmkid",
            },
            EngineEvent::CaptureRejected { bssid: "b".into() },
            EngineEvent::ManifestAppended { bssid: "b".into() },
            EngineEvent::Submitted { bssid: "b".into() },
            EngineEvent::ReverifyStarted { bssid: "b".into() },
            EngineEvent::PskRotated { bssid: "b".into() },
            EngineEvent::CrackSync {
                bssid: "b".into(),
                cracked: true,
                backend: "wpa-sec".into(),
            },
            EngineEvent::Reward {
                bssid: "b".into(),
                delta: 1,
            },
            EngineEvent::PetXp {
                amount: 1,
                reason: "r".into(),
            },
            EngineEvent::JoinStarted { ssid: "b".into() },
            EngineEvent::JoinSucceeded { ssid: "b".into() },
            EngineEvent::JoinFailed {
                ssid: "b".into(),
                strikes: 1,
            },
            EngineEvent::JoinLost { ssid: "b".into() },
            EngineEvent::PortalActivated { reason: "r".into() },
            EngineEvent::Reprovisioned { ssid: "b".into() },
            EngineEvent::JoinGateBlocked { reason: "r".into() },
            EngineEvent::AttackSweepPaused { reason: "r".into() },
            EngineEvent::NewHostDetected {
                ip: "10.0.0.52".into(),
            },
            EngineEvent::HostsDiscovered { hosts: 0 },
            EngineEvent::VulnFindings {
                host: "h".into(),
                count: 0,
            },
            EngineEvent::ServiceCracked {
                host: "h".into(),
                service: "ssh",
            },
            EngineEvent::LootRecorded {
                path: "/p".into(),
                bytes: 0,
            },
            EngineEvent::MoodChanged {
                from: crate::pet::Mood::Content,
                to: crate::pet::Mood::Excited,
                reason: "r".into(),
            },
            EngineEvent::CommentPosted {
                tier: crate::comment::CommentTier::Templates,
                text: "t".into(),
            },
        ];
        assert_eq!(samples.len(), 30, "every EngineEvent variant is covered");
        for ev in &samples {
            let parsed: serde_json::Value =
                serde_json::from_str(&ev.to_jsonl()).expect("valid JSONL");
            assert_eq!(parsed["event"], ev.kind(), "kind/tag drift on {ev:?}");
        }
    }
}
