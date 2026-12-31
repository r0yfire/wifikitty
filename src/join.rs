//! Join-driver seam (PROJECT_PLAN §8.1/§8.4/§8.6; Ragnar `wifi_manager.py`
//! precedent, clean-room): the managed STA link the post-join loop depends
//! on — join with a retry budget, captive-portal fallback, and auto-rejoin.
//!
//! The seam mirrors [`crate::radio::RadioDriver`]'s discipline: the network
//! view is **injected** (host tests run a scripted fake; the device binds
//! the real STA/portal implementation behind the same trait), all I/O is
//! fail-closed (a driver malfunction is an error, never a guessed link
//! state), and every state change rides the typed event spine.
//!
//! Three pieces, one per seam side:
//!
//! - [`JoinDriver`] — the injected network view (link state, scan, join,
//!   leave, portal up/down).
//! - [`JoinSupervisor`] — the state machine: per-SSID strike budget,
//!   §8.6 captive-portal fallback (first boot with no saved network, or
//!   join budget exhausted), portal-driven reprovision → auto-rejoin.
//! - [`JoinLedger`] — the event-sourced consumer view (**join events →
//!   engine state**): folds the supervisor's events into a [`JoinState`]
//!   the post-join orchestrator gates on (parity row 1: Bjorn's
//!   `is_wifi_connected()`).
//!
//! Secrets hygiene (§8.6): provisioning tracks *which* SSIDs have saved
//! credentials — never the credentials themselves on events or state; the
//! credential store is [`crate::provision`]'s owner-only book (M5).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::event_bus::{EngineEvent, EventBus};

/// Join-driver malfunction class — fail closed, never a guessed answer.
/// Distinct from a join *failure* (the network answered "no"): an error
/// here ends the sync; a failure grows the strike budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinError {
    /// STA operations are blocked while the captive portal is up.
    PortalMode,
    /// The network view is not ready (driver error / no scan yet).
    Unavailable(String),
    /// An attempt exceeded its watchdog budget (device binding).
    Timeout,
}

impl fmt::Display for JoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JoinError::PortalMode => write!(f, "portal mode active"),
            JoinError::Unavailable(r) => write!(f, "network view unavailable: {r}"),
            JoinError::Timeout => write!(f, "join attempt timed out"),
        }
    }
}

impl std::error::Error for JoinError {}

/// One visible network in the injected view (§8.4 ARP-discovery input).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub ssid: String,
    pub rssi_dbm: i32,
}

/// The injected network view — the join-side analog of [`crate::radio::
/// RadioDriver`]. Every method is fail-closed: `Err` is a malfunction
/// (end the sync), `Ok` is the network's honest answer.
pub trait JoinDriver {
    /// Current link state: `Ok(Some(ssid))` connected, `Ok(None)` down.
    fn link_state(&mut self) -> Result<Option<String>, JoinError>;
    /// Visible networks (SSID + signal).
    fn scan_networks(&mut self) -> Result<Vec<NetworkInfo>, JoinError>;
    /// Attempt a STA join. `Ok(())` = the link is confirmed up; `Err` =
    /// the attempt failed (a strike) or the view malfunctioned.
    fn join(&mut self, ssid: &str) -> Result<(), JoinError>;
    /// Drop the current STA link.
    fn leave(&mut self) -> Result<(), JoinError>;
    /// Captive-portal (AP) mode up — provisioning fallback (§8.6).
    fn portal_up(&mut self) -> Result<(), JoinError>;
    /// Captive-portal mode down (rejoin succeeded).
    fn portal_down(&mut self) -> Result<(), JoinError>;
}

fn default_max_strikes() -> u32 {
    3
}

/// Join policy (§8.6: 3× STA-join failure → auto-portal re-provision).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JoinPolicy {
    /// Strikes per SSID before the portal fallback engages.
    #[serde(default = "default_max_strikes")]
    pub max_strikes: u32,
    /// Auto-raise the captive portal on budget exhaustion (buttonless
    /// fail-closed: provisioning is always reachable).
    #[serde(default = "default_portal_auto")]
    pub portal_auto: bool,
}

fn default_portal_auto() -> bool {
    true
}

impl Default for JoinPolicy {
    fn default() -> Self {
        JoinPolicy {
            max_strikes: default_max_strikes(),
            portal_auto: default_portal_auto(),
        }
    }
}

/// The link mode the supervisor is driving.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LinkMode {
    /// Managed STA (post-join attack pipeline runs here).
    #[default]
    Sta,
    /// Captive-portal AP mode (provisioning fallback).
    Portal,
}

impl fmt::Display for LinkMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkMode::Sta => f.write_str("sta"),
            LinkMode::Portal => f.write_str("portal"),
        }
    }
}

/// The engine-facing join state — what the post-join orchestrator gates
/// on (parity row 1). `Default` = **not joined** (fail closed: an
/// unknown link never unblocks the attack loop).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JoinState {
    pub connected: bool,
    pub ssid: Option<String>,
    pub mode: LinkMode,
}

impl JoinState {
    /// A joined state (demos/tests model the "joined" precondition).
    pub fn joined(ssid: &str) -> Self {
        JoinState {
            connected: true,
            ssid: Some(ssid.to_string()),
            mode: LinkMode::Sta,
        }
    }

    /// True only when the STA link is up — the orchestrator's gate.
    pub fn is_joined(&self) -> bool {
        self.connected && self.mode == LinkMode::Sta
    }
}

/// What one [`JoinSupervisor::sync`] did (demos, tests, future UI).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JoinReport {
    pub connected: bool,
    pub ssid: Option<String>,
    pub mode: LinkMode,
    /// Join attempts spent this sync.
    pub attempts: usize,
}

/// The join supervisor: retry budget + portal fallback + auto-rejoin
/// (§8.4/§8.6, Ragnar `wifi_manager.py` pattern). Holds the durable-ish
/// provisioning list and strike bookkeeping; every state change publishes
/// on the event spine so consumers fold it event-sourced ([`JoinLedger`]).
#[derive(Debug, Clone)]
pub struct JoinSupervisor {
    pub policy: JoinPolicy,
    /// SSIDs with saved credentials, in priority order. Secrets hygiene:
    /// SSID identity only — credentials never ride events or this state.
    pub provisioned: Vec<String>,
    pub mode: LinkMode,
    pub current_ssid: Option<String>,
    strikes: BTreeMap<String, u32>,
}

impl Default for JoinSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl JoinSupervisor {
    pub fn new() -> Self {
        JoinSupervisor {
            policy: JoinPolicy::default(),
            provisioned: Vec::new(),
            mode: LinkMode::Sta,
            current_ssid: None,
            strikes: BTreeMap::new(),
        }
    }

    /// Record saved credentials for an SSID (idempotent; order = priority).
    pub fn provision(&mut self, ssid: &str) {
        if !self.provisioned.iter().any(|s| s == ssid) {
            self.provisioned.push(ssid.to_string());
        }
    }

    /// Strikes recorded against an SSID.
    pub fn strikes(&self, ssid: &str) -> u32 {
        self.strikes.get(ssid).copied().unwrap_or(0)
    }

    /// The operator re-provisioned an SSID through the portal: the
    /// event fires and the strike budget resets — new credentials are
    /// new evidence (old strikes must not instantly re-trigger the
    /// portal). The auto-rejoin follows on the next [`Self::sync`].
    pub fn reprovision(&mut self, ssid: &str, bus: &mut EventBus) {
        self.provision(ssid);
        self.strikes.remove(ssid);
        bus.publish(EngineEvent::Reprovisioned {
            ssid: ssid.to_string(),
        });
    }

    /// The supervisor's own view (producers compare against it; the
    /// consumer view is [`JoinLedger`]'s).
    pub fn state(&self) -> JoinState {
        JoinState {
            connected: self.current_ssid.is_some(),
            ssid: self.current_ssid.clone(),
            mode: self.mode,
        }
    }

    /// One sync pass: read the link, join/repair/re-provision as needed.
    /// Fail closed — a driver malfunction ends the sync with `Err`; a
    /// failed join is a strike, never an error.
    pub fn sync(
        &mut self,
        driver: &mut dyn JoinDriver,
        bus: &mut EventBus,
    ) -> Result<JoinReport, JoinError> {
        let mut report = JoinReport {
            mode: self.mode,
            ..Default::default()
        };

        // 1. Link truth from the driver seam.
        if let Some(ssid) = driver.link_state()? {
            if self.current_ssid.as_deref() != Some(ssid.as_str()) {
                // Reconnected underneath us (e.g. manual join): adopt it.
                self.current_ssid = Some(ssid.clone());
                self.mode = LinkMode::Sta;
                bus.publish(EngineEvent::JoinSucceeded { ssid });
            }
            report.connected = true;
            report.ssid = self.current_ssid.clone();
            report.mode = self.mode;
            return Ok(report);
        }

        // 2. The link we believed in is gone.
        if let Some(prev) = self.current_ssid.take() {
            bus.publish(EngineEvent::JoinLost { ssid: prev });
        }

        // 3. No saved networks → first-boot captive portal (§8.6).
        if self.provisioned.is_empty() {
            if self.mode == LinkMode::Portal {
                return Ok(report); // already provisionable; stay quiet
            }
            return self.enter_portal(driver, bus, "no provisioned networks", report);
        }

        // 4. Portal mode: keep provisioning available, but auto-rejoin
        //    whenever a provisioned network is visible (post-reprovision).
        if self.mode == LinkMode::Portal {
            let nets = driver.scan_networks()?;
            let Some(target) = self.best_target(&nets) else {
                return Ok(report); // nothing visible to rejoin yet
            };
            driver.portal_down()?;
            return self.attempt_join(driver, &target, bus, true, report);
        }

        // 5. STA path: strongest provisioned network in view.
        let nets = driver.scan_networks()?;
        let Some(target) = self.best_target(&nets) else {
            // Provisioned but nothing visible: absence is not failure —
            // no strikes, no lever spent, retry next sync.
            return Ok(report);
        };
        self.attempt_join(driver, &target, bus, false, report)
    }

    /// Provisioned ∧ visible, strongest RSSI first; ties resolve by
    /// provisioning priority (deterministic).
    fn best_target(&self, nets: &[NetworkInfo]) -> Option<String> {
        nets.iter()
            .filter(|n| self.provisioned.iter().any(|s| s == &n.ssid))
            .max_by(|a, b| {
                a.rssi_dbm.cmp(&b.rssi_dbm).then_with(|| {
                    let pa = self.provisioned.iter().position(|s| s == &a.ssid);
                    let pb = self.provisioned.iter().position(|s| s == &b.ssid);
                    pb.cmp(&pa) // smaller priority index wins ties
                })
            })
            .map(|n| n.ssid.clone())
    }

    /// One join attempt: publish → driver → strike bookkeeping → portal
    /// fallback on budget exhaustion (§8.6).
    fn attempt_join(
        &mut self,
        driver: &mut dyn JoinDriver,
        ssid: &str,
        bus: &mut EventBus,
        from_portal: bool,
        mut report: JoinReport,
    ) -> Result<JoinReport, JoinError> {
        report.attempts += 1;
        bus.publish(EngineEvent::JoinStarted {
            ssid: ssid.to_string(),
        });
        match driver.join(ssid) {
            Ok(()) => {
                self.strikes.remove(ssid);
                self.current_ssid = Some(ssid.to_string());
                self.mode = LinkMode::Sta;
                bus.publish(EngineEvent::JoinSucceeded {
                    ssid: ssid.to_string(),
                });
                report.connected = true;
                report.ssid = Some(ssid.to_string());
                report.mode = self.mode;
                Ok(report)
            }
            Err(e) => {
                let n = {
                    let c = self.strikes.entry(ssid.to_string()).or_insert(0);
                    *c = c.saturating_add(1);
                    *c
                };
                bus.publish(EngineEvent::JoinFailed {
                    ssid: ssid.to_string(),
                    strikes: n,
                });
                if n >= self.policy.max_strikes && self.policy.portal_auto {
                    // §8.6: budget exhausted → captive-portal fallback.
                    return self.enter_portal(
                        driver,
                        bus,
                        &format!("join budget exhausted ({n} strikes): {e}"),
                        report,
                    );
                }
                if from_portal {
                    // Rejoin failed: restore the portal so provisioning
                    // stays reachable (buttonless fail-closed).
                    driver.portal_up()?;
                }
                Ok(report)
            }
        }
    }

    /// Raise the captive portal (provisioning fallback, §8.6). The
    /// report carries over the attempt count (honest accounting); the
    /// published transition fires exactly once (idempotent re-entry
    /// stays quiet — callers guard on the mode).
    fn enter_portal(
        &mut self,
        driver: &mut dyn JoinDriver,
        bus: &mut EventBus,
        reason: &str,
        mut report: JoinReport,
    ) -> Result<JoinReport, JoinError> {
        driver.portal_up()?;
        self.mode = LinkMode::Portal;
        self.current_ssid = None;
        bus.publish(EngineEvent::PortalActivated {
            reason: reason.to_string(),
        });
        report.connected = false;
        report.ssid = None;
        report.mode = self.mode;
        Ok(report)
    }
}

/// The event-sourced consumer view — **join events → engine state**
/// (verification policy §7): the same fold discipline as the reward
/// ledger, so the orchestrator's gate reads state that provably agrees
/// with the event log (and could be rebuilt from the audit ring after a
/// restart). Pure observer: events in, state out, no control flow.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JoinLedger {
    state: JoinState,
}

impl JoinLedger {
    pub fn consume(&mut self, event: &EngineEvent) {
        match event {
            EngineEvent::JoinSucceeded { ssid } => {
                self.state.connected = true;
                self.state.ssid = Some(ssid.clone());
                self.state.mode = LinkMode::Sta;
            }
            EngineEvent::JoinFailed { .. } | EngineEvent::JoinLost { .. } => {
                self.state.connected = false;
                self.state.ssid = None;
            }
            EngineEvent::PortalActivated { .. } => {
                self.state.mode = LinkMode::Portal;
                self.state.connected = false;
                self.state.ssid = None;
            }
            // JoinStarted / Reprovisioned: no link change yet (an attempt
            // in flight / provisioning bookkeeping); everything else is
            // not join territory.
            _ => {}
        }
    }

    pub fn state(&self) -> &JoinState {
        &self.state
    }

    pub fn is_joined(&self) -> bool {
        self.state.is_joined()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scripted network view (the host-side fake; the device binds the
    /// real STA/portal implementation behind the same trait).
    struct FakeView {
        nets: Vec<NetworkInfo>,
        connected: Option<String>,
        fail_join: Vec<String>,
        portal: bool,
        join_calls: Vec<String>,
        portal_ups: u32,
    }

    impl FakeView {
        fn new(nets: Vec<NetworkInfo>) -> Self {
            FakeView {
                nets,
                connected: None,
                fail_join: Vec::new(),
                portal: false,
                join_calls: Vec::new(),
                portal_ups: 0,
            }
        }
        fn with_failures(mut self, fail: Vec<String>) -> Self {
            self.fail_join = fail;
            self
        }
    }

    impl JoinDriver for FakeView {
        fn link_state(&mut self) -> Result<Option<String>, JoinError> {
            Ok(self.connected.clone())
        }
        fn scan_networks(&mut self) -> Result<Vec<NetworkInfo>, JoinError> {
            Ok(self.nets.clone())
        }
        fn join(&mut self, ssid: &str) -> Result<(), JoinError> {
            self.join_calls.push(ssid.to_string());
            if self.portal {
                return Err(JoinError::PortalMode);
            }
            if self.fail_join.iter().any(|f| f == ssid) {
                return Err(JoinError::Timeout);
            }
            self.connected = Some(ssid.to_string());
            Ok(())
        }
        fn leave(&mut self) -> Result<(), JoinError> {
            self.connected = None;
            Ok(())
        }
        fn portal_up(&mut self) -> Result<(), JoinError> {
            self.portal = true;
            self.connected = None;
            self.portal_ups += 1;
            Ok(())
        }
        fn portal_down(&mut self) -> Result<(), JoinError> {
            self.portal = false;
            Ok(())
        }
    }

    fn nets() -> Vec<NetworkInfo> {
        vec![
            NetworkInfo {
                ssid: "mesh-home".into(),
                rssi_dbm: -40,
            },
            NetworkInfo {
                ssid: "cafe-guest".into(),
                rssi_dbm: -60,
            },
            NetworkInfo {
                ssid: "field-net".into(),
                rssi_dbm: -80,
            },
        ]
    }

    /// First boot with no saved network → captive portal (§8.6): the
    /// buttonless device is always provisionable, never stuck.
    #[test]
    fn first_boot_raises_portal() {
        let mut sup = JoinSupervisor::new();
        let mut driver = FakeView::new(nets());
        let mut bus = EventBus::new();
        let report = sup.sync(&mut driver, &mut bus).expect("sync ok");
        assert!(!report.connected);
        assert_eq!(report.mode, LinkMode::Portal);
        assert!(bus.events().iter().any(
            |e| matches!(e, EngineEvent::PortalActivated { reason } if reason.contains("no provisioned"))
        ));
        // Idempotent: staying in the portal publishes nothing new.
        let n = bus.events().len();
        sup.sync(&mut driver, &mut bus).expect("sync ok");
        assert_eq!(
            bus.events().len(),
            n,
            "quiet while waiting for provisioning"
        );
    }

    /// §8.6 strike budget: repeated join failures grow the counter; the
    /// budget (3) exhaustion raises the portal — every step on the bus.
    #[test]
    fn join_budget_exhaustion_falls_back_to_portal() {
        let mut sup = JoinSupervisor::new();
        sup.provision("flaky-net");
        let mut driver = FakeView::new(vec![NetworkInfo {
            ssid: "flaky-net".into(),
            rssi_dbm: -50,
        }])
        .with_failures(vec!["flaky-net".into()]);
        let mut bus = EventBus::new();

        for expected in 1..=3 {
            let report = sup.sync(&mut driver, &mut bus).expect("sync ok");
            assert!(!report.connected);
            assert_eq!(report.attempts, 1);
            assert_eq!(sup.strikes("flaky-net"), expected);
        }
        let failures: Vec<_> = bus
            .events()
            .iter()
            .filter(|e| matches!(e, EngineEvent::JoinFailed { .. }))
            .collect();
        assert_eq!(failures.len(), 3);
        assert!(bus.events().iter().any(
            |e| matches!(e, EngineEvent::PortalActivated { reason } if reason.contains("budget"))
        ));
        assert_eq!(sup.mode, LinkMode::Portal);
    }

    /// Portal-driven reprovision → auto-rejoin: new credentials reset the
    /// strike budget, the portal comes down, the link comes up — and the
    /// event order is honest (Started before Succeeded, Lost before
    /// anything on a dropped link).
    #[test]
    fn reprovision_rejoins_and_resets_budget() {
        let mut sup = JoinSupervisor::new();
        sup.provision("mesh-home");
        let mut driver = FakeView::new(nets()).with_failures(vec!["mesh-home".into()]);
        let mut bus = EventBus::new();
        for _ in 0..3 {
            sup.sync(&mut driver, &mut bus).expect("sync ok");
        }
        assert_eq!(sup.mode, LinkMode::Portal);

        // The operator re-provisions through the portal; the network
        // now answers.
        driver.fail_join.clear();
        sup.reprovision("mesh-home", &mut bus);
        assert_eq!(
            sup.strikes("mesh-home"),
            0,
            "new credentials are new evidence"
        );
        let report = sup.sync(&mut driver, &mut bus).expect("sync ok");
        assert!(report.connected);
        assert_eq!(report.ssid.as_deref(), Some("mesh-home"));
        assert_eq!(report.mode, LinkMode::Sta);
        assert!(!driver.portal, "portal down after a successful rejoin");

        let kinds: Vec<_> = bus.events().iter().map(|e| e.kind()).collect();
        let started = kinds.iter().position(|k| *k == "join_started").unwrap();
        let succeeded = kinds.iter().position(|k| *k == "join_succeeded").unwrap();
        assert!(started < succeeded, "attempt before confirmation");
        assert!(kinds.contains(&"reprovisioned"));
    }

    /// Target choice: strongest provisioned network wins; unprovisioned
    /// networks are never joined; provisioned-but-invisible spends
    /// nothing (absence is not failure).
    #[test]
    fn best_target_is_provisioned_and_strongest() {
        let mut sup = JoinSupervisor::new();
        sup.provision("cafe-guest");
        sup.provision("field-net");
        let mut driver = FakeView::new(nets());
        let mut bus = EventBus::new();
        // field-net (-80) is provisioned and visible; cafe-guest too —
        // cafe is stronger, so it wins despite lower priority.
        let report = sup.sync(&mut driver, &mut bus).expect("sync ok");
        assert!(report.connected);
        assert_eq!(report.ssid.as_deref(), Some("cafe-guest"));
        assert_eq!(driver.join_calls, vec!["cafe-guest".to_string()]);

        // Provisioned but invisible: quiet, no strikes, no attempts.
        let mut sup2 = JoinSupervisor::new();
        sup2.provision("gone-net");
        let mut driver2 = FakeView::new(nets());
        let mut bus2 = EventBus::new();
        let r = sup2.sync(&mut driver2, &mut bus2).expect("sync ok");
        assert!(!r.connected);
        assert_eq!(r.attempts, 0);
        assert_eq!(sup2.strikes("gone-net"), 0);
        assert!(driver2.join_calls.is_empty());
        assert!(bus2.events().is_empty());
    }

    /// Lost link: the drop is published (JoinLost) and the event-sourced
    /// consumer view agrees (fail closed — no stale "joined").
    #[test]
    fn lost_link_is_published_and_folded() {
        use std::sync::{Arc, Mutex};
        let mut sup = JoinSupervisor::new();
        sup.provision("mesh-home");
        let mut driver = FakeView::new(nets());
        let mut bus = EventBus::new();
        let ledger = Arc::new(Mutex::new(JoinLedger::default()));
        {
            let sink = ledger.clone();
            bus.subscribe(move |e: &EngineEvent| sink.lock().expect("ledger").consume(e));
        }
        let is_joined = || ledger.lock().expect("ledger").is_joined();

        sup.sync(&mut driver, &mut bus).expect("join");
        assert!(is_joined());
        // The link drops underneath us.
        driver.connected = None;
        let report = sup.sync(&mut driver, &mut bus).expect("sync");
        assert!(report.connected, "rejoin succeeded");
        driver.connected = None;
        // ...and now the network refuses the rejoin: the drop is
        // published, the ledger folds it, and the stale "joined" is gone.
        driver.fail_join.push("mesh-home".into());
        let report = sup.sync(&mut driver, &mut bus).expect("sync");
        assert!(!report.connected);
        assert!(bus
            .events()
            .iter()
            .any(|e| matches!(e, EngineEvent::JoinLost { .. })));
        assert!(!is_joined(), "consumer view agrees, fail closed");
    }

    /// The ledger fold itself: every join event moves the state the
    /// orchestrator gates on; unknown events never perturb it.
    #[test]
    fn ledger_folds_join_events_into_state() {
        let mut ledger = JoinLedger::default();
        assert!(!ledger.is_joined(), "default is not joined (fail closed)");
        ledger.consume(&EngineEvent::JoinStarted { ssid: "n".into() });
        assert!(!ledger.is_joined(), "an attempt is not a link");
        ledger.consume(&EngineEvent::JoinSucceeded { ssid: "n".into() });
        assert!(ledger.is_joined());
        assert_eq!(ledger.state().ssid.as_deref(), Some("n"));
        ledger.consume(&EngineEvent::JoinLost { ssid: "n".into() });
        assert!(!ledger.is_joined());
        ledger.consume(&EngineEvent::JoinSucceeded { ssid: "n".into() });
        ledger.consume(&EngineEvent::PortalActivated { reason: "r".into() });
        assert!(!ledger.is_joined());
        assert_eq!(ledger.state().mode, LinkMode::Portal);
        // Non-join events never perturb the fold.
        let before = ledger.state().clone();
        ledger.consume(&EngineEvent::Scan { aps: 3 });
        ledger.consume(&EngineEvent::PetXp {
            amount: 1,
            reason: "r".into(),
        });
        assert_eq!(ledger.state(), &before);
    }
}
