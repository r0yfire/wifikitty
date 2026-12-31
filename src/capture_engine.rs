//! M1 headless capture engine (PROJECT_PLAN §8.3 / §9-M1).
//!
//! The multi-epoch L2 capture loop on the core spine: monitor scan →
//! pre-scan gating (decaying blacklist + hop schedule, [`crate::prescan`])
//! → PMF-aware lever work through the radio-driver seam
//! ([`crate::radio::RadioDriver`]) → verified acceptance (§8.3, no
//! false-positive XP) → durable manifests → async crack-sync (§8.5
//! backend pipeline: wpa-sec / potfile / manual, injected via
//! [`crate::crack_sync::CrackBackend`]) → reward/pet events (§8.7).
//!
//! Headless by construction (§9-M1 exit criterion): the clock, the radio
//! driver, and the crack outcome are all injected, and every surface is a
//! pure [`EventBus`] observer — the engine passes with **no surfaces
//! attached** (proven by `capture_engine_runs_headless_with_no_surfaces_attached`).
//!
//! Durability (§8.8): with a `state_dir` configured, every epoch persists
//! the manifest, the decaying blacklist, the versioned engine state, and
//! the incremental redacted audit ring — so [`CaptureEngine::load`]
//! resumes after a restart with no double-counting (sync loss becomes
//! replay, never data loss). One data root belongs to one engine kind:
//! the capture engine and the post-join [`crate::engine::Orchestrator`]
//! must not share a root until the unified state schema lands (M5).

use std::path::{Path, PathBuf};

use crate::catalog::Catalog;
use crate::crack_sync::{CrackBackend, CrackOutcome};
use crate::dispatch::{
    self, Arms, Decision, DispatchRequest, DispatchState, RetryPolicy, ScopePolicy,
};
use crate::event_bus::{EngineEvent, EventBus};
use crate::manifest::{CaptureQuality, ManifestEntry, ManifestState, ManifestStore};
use crate::prescan::{hop_schedule, prescan_gate, Blacklist, ChannelPolicy, GateDecision};
use crate::radio::{accept_capture, RadioDriver};
use crate::rewards::XP_PER_CRACK;
use crate::state_store::{store_at, EngineState, ENGINE_STATE_VERSION};

/// Per-epoch bookkeeping returned to callers (demos, tests, future UI).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaptureEpochReport {
    pub scanned: usize,
    pub verified: usize,
    pub rejected: usize,
    pub skipped_blacklisted: usize,
    pub skipped_captured: usize,
    pub submitted: usize,
    pub cracked: usize,
    pub xp_delta: i32,
}

/// Engine configuration. `state_dir` = §8.8 data root (persistence on);
/// `None` = memory only. Rate/budget mirror the sim harness defaults.
#[derive(Debug, Clone)]
pub struct CaptureConfig {
    pub state_dir: Option<PathBuf>,
    /// Monitor-phase hop/dwell policy (contract-tested against the
    /// catalog's `capture.passive` param range).
    pub channel_policy: ChannelPolicy,
    pub rate_limit_per_min: u32,
    pub daily_budget: u32,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            state_dir: None,
            channel_policy: ChannelPolicy::default(),
            rate_limit_per_min: 30,
            daily_budget: 1_000,
        }
    }
}

fn quality_name(q: CaptureQuality) -> &'static str {
    match q {
        CaptureQuality::Pmkid => "pmkid",
        CaptureQuality::Eapol => "eapol",
        CaptureQuality::Partial => "partial",
    }
}

/// The headless capture engine: one epoch = scan → gated lever work →
/// crack-sync → persist. All inputs injected (clock via `now`, driver via
/// `driver`, crack outcomes via `oracle`), all outputs typed events on
/// `bus` plus durable §8.8 artifacts.
#[derive(Debug, Default)]
pub struct CaptureEngine {
    /// Durable per-target record (§8.8 `manifests/`).
    pub manifest: ManifestStore,
    /// Decaying pre-scan blacklist (§8.3), durable across restarts.
    pub blacklist: Blacklist,
    /// Dispatch bookkeeping (rate/cooldown) — per-run by design: cooldowns
    /// are tactical and short-lived, unlike manifest/blacklist records.
    dispatch_state: DispatchState,
    /// Capture XP booked by this engine (persists via [`EngineState`]).
    pub xp: i32,
    /// Captures cracked by this engine (persists via [`EngineState`]).
    pub cracked_count: usize,
    /// Bus events already written to the audit ring (incremental audit).
    /// Per-instance: pair with a per-instance bus.
    audited_upto: usize,
}

impl CaptureEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resume after restart (§8.8 durability): manifest, blacklist, and
    /// XP/crack counters reload from the data root. Fail closed — a
    /// corrupt record is an error, never a silent reset. First boot (no
    /// files) yields a fresh engine.
    pub fn load(root: &Path) -> Result<Self, String> {
        let store = store_at(root);
        let manifest = store.load_manifests()?.unwrap_or_default();
        let blacklist = store.load_blacklist()?.unwrap_or_default();
        let (xp, cracked_count) = match store.load_state()? {
            Some(s) => (s.xp, s.cracked_count),
            None => (0, 0),
        };
        Ok(Self {
            manifest,
            blacklist,
            xp,
            cracked_count,
            ..Self::default()
        })
    }

    /// Run one capture epoch at `now`. `driver` is the monitor-mode radio
    /// seam; `oracle` is the crack-sync seam (§8.5: the backend pipeline —
    /// wpa-sec / potfile / manual, offline-first). Publishes typed events
    /// on `bus`; persists §8.8 artifacts when [`CaptureConfig::state_dir`]
    /// is set. Scan failure is fail-closed: the epoch ends and nothing
    /// downstream may run without a scan view.
    #[allow(clippy::too_many_arguments)]
    pub fn epoch(
        &mut self,
        catalog: &Catalog,
        arms: &Arms,
        scope: &ScopePolicy,
        retry: &RetryPolicy,
        cfg: &CaptureConfig,
        now: u64,
        driver: &mut dyn RadioDriver,
        oracle: &mut dyn CrackBackend,
        bus: &mut EventBus,
    ) -> Result<CaptureEpochReport, String> {
        let mut report = CaptureEpochReport::default();

        // 1. Monitor-phase scan through the driver seam (§8.2).
        let bsses = driver.scan().map_err(|e| format!("scan: {e}"))?;
        report.scanned = bsses.len();
        bus.publish(EngineEvent::Scan { aps: bsses.len() });

        // 2. Pre-scan gating + lever work over the hop schedule (§8.3).
        //    The gate — not this loop — owns skip-vs-lever decisions.
        for channel in hop_schedule(&bsses, &cfg.channel_policy) {
            for bss in bsses.iter().filter(|b| b.channel == channel) {
                // Skip-captured targeting (§8.5): verified material in
                // flight (submitted) or cracked is never re-levered —
                // across epochs and across restarts (the manifest is
                // durable, so the policy survives too).
                if let Some(entry) = self.manifest.get(&bss.bssid) {
                    if matches!(
                        entry.state,
                        ManifestState::Submitted | ManifestState::Cracked
                    ) {
                        report.skipped_captured += 1;
                        bus.publish(EngineEvent::SkippedAlreadyCaptured {
                            bssid: bss.bssid.clone(),
                        });
                        continue;
                    }
                }
                match prescan_gate(bss, &self.blacklist, now) {
                    GateDecision::Skip { .. } => {
                        report.skipped_blacklisted += 1;
                        bus.publish(EngineEvent::SkippedBlacklisted {
                            bssid: bss.bssid.clone(),
                        });
                    }
                    GateDecision::Capture { lever } => {
                        bus.publish(EngineEvent::LeverSelected {
                            bssid: bss.bssid.clone(),
                            lever: lever.name(),
                        });
                        if !self.gate(
                            catalog,
                            arms,
                            scope,
                            retry,
                            cfg,
                            now,
                            lever.action_id(),
                            serde_json::json!({"bssid": bss.bssid, "channel": bss.channel}),
                            bus,
                        ) {
                            continue;
                        }
                        // Driver output → verified acceptance (§8.3):
                        // unverified evidence strikes the blacklist and
                        // never reaches the manifest — no false-positive
                        // XP, ever.
                        let evidence = driver
                            .apply_lever(lever, &bss.bssid)
                            .map_err(|e| format!("lever {}: {e}", lever.name()))?;
                        match accept_capture(&evidence) {
                            None => {
                                report.rejected += 1;
                                self.blacklist.note_failure(&bss.bssid, now);
                                bus.publish(EngineEvent::CaptureRejected {
                                    bssid: bss.bssid.clone(),
                                });
                            }
                            Some(quality) => {
                                report.verified += 1;
                                self.blacklist.note_success(&bss.bssid);
                                bus.publish(EngineEvent::CaptureVerified {
                                    bssid: bss.bssid.clone(),
                                    quality: quality_name(quality),
                                });
                                self.manifest.record_capture(
                                    &bss.bssid,
                                    &bss.ssid,
                                    bss.channel,
                                    bss.pmf,
                                    quality,
                                    now,
                                );
                                bus.publish(EngineEvent::ManifestAppended {
                                    bssid: bss.bssid.clone(),
                                });
                                if arms.is_armed("crack_upload")
                                    && self.manifest.mark_submitted(&bss.bssid, now).is_ok()
                                {
                                    report.submitted += 1;
                                    bus.publish(EngineEvent::Submitted {
                                        bssid: bss.bssid.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Crack-sync phase (§8.5): the injected backend pipeline
        //    answers in-flight rows — offline-first, fail closed (a
        //    pending/negative result leaves the entry Submitted, retried
        //    next epoch: replay, not loss). Confirmed cracks are recorded
        //    with their PSK and flow to reward/pet events exactly once,
        //    with the answering backend's provenance on the event.
        let submitted: Vec<ManifestEntry> = self
            .manifest
            .iter()
            .filter(|e| e.state == ManifestState::Submitted)
            .cloned()
            .collect();
        for entry in submitted {
            let outcome = oracle.check(&entry, now);
            let (cracked, backend) = match &outcome {
                CrackOutcome::Cracked { backend, .. } => (true, *backend),
                CrackOutcome::Pending { backend } => (false, *backend),
                CrackOutcome::Negative { backend } => (false, *backend),
            };
            bus.publish(EngineEvent::CrackSync {
                bssid: entry.bssid.clone(),
                cracked,
                backend: backend.to_string(),
            });
            if cracked && self.manifest.mark_cracked(&entry.bssid, now).is_ok() {
                if let CrackOutcome::Cracked { psk: Some(psk), .. } = &outcome {
                    let _ = self.manifest.set_psk(&entry.bssid, psk);
                }
                report.cracked += 1;
                report.xp_delta += XP_PER_CRACK;
                self.xp += XP_PER_CRACK;
                self.cracked_count += 1;
                let ssid = self
                    .manifest
                    .get(&entry.bssid)
                    .map(|e| e.ssid.clone())
                    .unwrap_or_default();
                bus.publish(EngineEvent::Reward {
                    bssid: entry.bssid.clone(),
                    delta: XP_PER_CRACK,
                });
                bus.publish(EngineEvent::PetXp {
                    amount: XP_PER_CRACK,
                    reason: format!("handshake cracked: {ssid}"),
                });
            }
        }

        // 4. Durability at epoch end (§8.8).
        self.persist(cfg, arms, bus, now)?;
        Ok(report)
    }

    /// One dispatch-gate call — the engine's only path to "allowed".
    #[allow(clippy::too_many_arguments)]
    fn gate(
        &mut self,
        catalog: &Catalog,
        arms: &Arms,
        scope: &ScopePolicy,
        retry: &RetryPolicy,
        cfg: &CaptureConfig,
        now: u64,
        action: &str,
        params: serde_json::Value,
        bus: &mut EventBus,
    ) -> bool {
        let req = DispatchRequest {
            action_id: action,
            params: serde_json::from_value(params).expect("engine params are valid JSON"),
            ssid: None,
            rssi: None,
            open_ports: None,
        };
        match dispatch::check(
            catalog,
            arms,
            scope,
            retry,
            &mut self.dispatch_state,
            req,
            now,
            cfg.rate_limit_per_min,
            cfg.daily_budget,
        ) {
            Decision::Allowed => true,
            Decision::Denied(reason) => {
                bus.publish(EngineEvent::DispatchDenied {
                    action: action.to_string(),
                    reason,
                });
                false
            }
        }
    }

    /// Durability at epoch end (§8.8): manifest + blacklist + versioned
    /// state + incremental audit. Audit is cumulative across instances
    /// (each instance pairs with its own bus and starts its ring offset
    /// at zero); the ring is a durable log, not a per-run buffer.
    fn persist(
        &mut self,
        cfg: &CaptureConfig,
        arms: &Arms,
        bus: &EventBus,
        now: u64,
    ) -> Result<(), String> {
        let Some(root) = &cfg.state_dir else {
            return Ok(());
        };
        let store = store_at(root);
        store.save_manifests(&self.manifest)?;
        store.save_blacklist(&self.blacklist)?;
        let mut arm_names: Vec<String> = arms.armed.iter().cloned().collect();
        arm_names.sort();
        let state = EngineState {
            version: ENGINE_STATE_VERSION,
            arms: arm_names,
            pause_reason: None,
            updated_epoch_s: now,
            xp: self.xp,
            cracked_count: self.cracked_count,
        };
        store.save_state(&state)?;
        for event in bus.events_since(self.audited_upto) {
            store.audit(event)?;
        }
        self.audited_upto = bus.events().len();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crack_sync::ClosureBackend;
    use crate::sim::{demo_aps, demo_arms, FakeAp, FakeRadioDriver, DEMO_NOW_EPOCH_S};
    use crate::state_store::StateStore;

    const T0: u64 = DEMO_NOW_EPOCH_S;

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wifikitty-capture-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    /// The demo crack oracle: a BSS cracks iff its fake AP says so.
    fn demo_oracle(aps: &[FakeAp]) -> impl Fn(&str) -> bool + '_ {
        move |bssid: &str| aps.iter().any(|a| a.bssid == bssid && a.crackable)
    }

    /// §9-M1 exit criterion, host-side: the engine passes with **no
    /// surfaces attached** — zero bus subscribers through a full
    /// multi-epoch loop, yet every §8.8 artifact is produced and
    /// self-consistent (typed events still flow; surfaces are strictly
    /// optional consumers, §8.1).
    #[test]
    fn capture_engine_runs_headless_with_no_surfaces_attached() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let root = temp_root("headless");
        let cfg = CaptureConfig {
            state_dir: Some(root.clone()),
            ..Default::default()
        };
        let store = StateStore::new(&root);
        let aps = demo_aps();
        let mut oracle = ClosureBackend(demo_oracle(&aps));

        let mut driver = FakeRadioDriver::new(aps.clone());
        let mut engine = CaptureEngine::new();
        let mut bus = EventBus::new();
        assert_eq!(bus.subscriber_count(), 0, "headless: no surfaces");

        let mut verified = 0;
        let mut cracked = 0;
        let mut xp = 0;
        for now in [T0, T0 + 300] {
            let report = engine
                .epoch(
                    &catalog,
                    &demo_arms(),
                    &ScopePolicy::default(),
                    &RetryPolicy::default(),
                    &cfg,
                    now,
                    &mut driver,
                    &mut oracle,
                    &mut bus,
                )
                .expect("epoch ok");
            verified += report.verified;
            cracked += report.cracked;
            xp += report.xp_delta;
        }

        // The loop ran and booked honestly: three verified captures (the
        // client-less lab AP included, via client-free PMKID
        // solicitation), two cracks, no false-positive XP for the lab.
        assert_eq!(verified, 3);
        assert_eq!(cracked, 2);
        assert_eq!(xp, 2 * XP_PER_CRACK);
        assert_eq!(bus.subscriber_count(), 0, "still headless at the end");
        assert!(bus
            .events()
            .iter()
            .any(|e| matches!(e, EngineEvent::Scan { aps: 3 })));

        // §8.8 artifacts on disk, self-consistent with the engine's books.
        let manifest = store.load_manifests().expect("load").expect("saved");
        assert_eq!(manifest.len(), 3);
        assert_eq!(manifest.count_state(ManifestState::Cracked), 2);
        let state = store.load_state().expect("load").expect("saved");
        assert_eq!(state.version, ENGINE_STATE_VERSION);
        assert_eq!(state.xp, xp);
        assert_eq!(state.cracked_count, cracked);
        assert!(store.blacklist_path().exists(), "blacklist persists");
        assert_eq!(
            store.audit_len().expect("audit len"),
            bus.events().len(),
            "audit ring holds every event, zero-subscriber run included"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    /// Skip-captured targeting (§8.5) across epochs: once material is in
    /// flight or cracked, levers are never spent again and XP stays flat —
    /// across as many epochs as the battery allows.
    #[test]
    fn multi_epoch_loop_never_double_counts_cracks() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let aps = demo_aps();
        let mut oracle = ClosureBackend(demo_oracle(&aps));
        let mut driver = FakeRadioDriver::new(aps.clone());
        let mut engine = CaptureEngine::new();
        let mut bus = EventBus::new();
        let cfg = CaptureConfig::default();

        let r1 = engine
            .epoch(
                &catalog,
                &demo_arms(),
                &ScopePolicy::default(),
                &RetryPolicy::default(),
                &cfg,
                T0,
                &mut driver,
                &mut oracle,
                &mut bus,
            )
            .expect("epoch 1");
        assert_eq!(
            (r1.verified, r1.cracked, r1.xp_delta, r1.skipped_captured),
            (3, 2, 2 * XP_PER_CRACK, 0)
        );
        for (i, now) in [T0 + 300, T0 + 600, T0 + 2_000].into_iter().enumerate() {
            let r = engine
                .epoch(
                    &catalog,
                    &demo_arms(),
                    &ScopePolicy::default(),
                    &RetryPolicy::default(),
                    &cfg,
                    now,
                    &mut driver,
                    &mut oracle,
                    &mut bus,
                )
                .expect("idle epoch");
            assert_eq!(
                (r.verified, r.cracked, r.xp_delta, r.skipped_captured),
                (0, 0, 0, 3),
                "epoch {} re-levers nothing",
                i + 2
            );
        }
        assert_eq!(engine.xp, 2 * XP_PER_CRACK);
        assert_eq!(engine.cracked_count, 2);
        // Exactly three verified captures ever; the lab stayed Submitted
        // (uncrackable in the demo) and was never re-levered.
        assert_eq!(
            bus.events()
                .iter()
                .filter(|e| matches!(e, EngineEvent::CaptureVerified { .. }))
                .count(),
            3
        );
        assert_eq!(
            engine
                .manifest
                .get("02:aa:bb:00:00:03")
                .expect("lab row")
                .state,
            ManifestState::Submitted
        );
    }

    /// §8.8 durability contract: a restart resumes from disk — manifest,
    /// blacklist, XP and crack counters reload; the audit ring is
    /// cumulative and ends with the post-restart events; nothing is
    /// re-captured or double-counted after the reboot.
    #[test]
    fn capture_loop_resumes_across_restart() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let root = temp_root("resume");
        let cfg = CaptureConfig {
            state_dir: Some(root.clone()),
            ..Default::default()
        };
        let store = StateStore::new(&root);
        let aps = demo_aps();
        let mut oracle = ClosureBackend(demo_oracle(&aps));

        // Boot 1: one epoch, then "power loss".
        let mut driver = FakeRadioDriver::new(aps.clone());
        let mut engine = CaptureEngine::new();
        let mut bus = EventBus::new();
        engine
            .epoch(
                &catalog,
                &demo_arms(),
                &ScopePolicy::default(),
                &RetryPolicy::default(),
                &cfg,
                T0,
                &mut driver,
                &mut oracle,
                &mut bus,
            )
            .expect("boot-1 epoch");
        let boot1_xp = engine.xp;
        let boot1_manifest = engine.manifest.clone();
        let boot1_audited = store.audit_len().expect("audit len");
        drop(engine);
        drop(bus);

        // Boot 2: fresh engine + bus, resumed from disk.
        let mut driver2 = FakeRadioDriver::new(aps.clone());
        let mut engine2 = CaptureEngine::load(&root).expect("resume");
        let mut bus2 = EventBus::new();
        assert_eq!(engine2.manifest, boot1_manifest, "manifest reloads");
        assert_eq!(engine2.xp, boot1_xp, "XP counter reloads");
        let r2 = engine2
            .epoch(
                &catalog,
                &demo_arms(),
                &ScopePolicy::default(),
                &RetryPolicy::default(),
                &cfg,
                T0 + 300,
                &mut driver2,
                &mut oracle,
                &mut bus2,
            )
            .expect("boot-2 epoch");
        assert_eq!(r2.verified, 0, "nothing re-captured after restart");
        assert_eq!(r2.cracked, 0, "no double cracks after restart");
        assert_eq!(
            r2.skipped_captured, 3,
            "skip-captured reads reloaded manifest"
        );
        assert_eq!(engine2.xp, boot1_xp, "no double XP after restart");

        // Audit ring is cumulative: boot-2 events appended after boot-1's,
        // and the ring ENDS with boot-2's events byte-identical.
        let len2 = store.audit_len().expect("audit len");
        assert!(len2 >= boot1_audited + bus2.events().len());
        let raw = std::fs::read_to_string(store.audit_path()).expect("audit file");
        let lines: Vec<serde_json::Value> = raw
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("valid JSONL"))
            .collect();
        let tail = &lines[lines.len() - bus2.events().len()..];
        assert_eq!(tail.len(), bus2.events().len());
        for (event, line) in bus2.events().iter().zip(tail) {
            assert_eq!(
                *line,
                serde_json::to_value(event).expect("event serialization"),
                "audit tail must match the post-restart bus"
            );
        }
        std::fs::remove_dir_all(&root).ok();
    }

    /// Blacklist durability + decay contract (§8.3/§8.8): strikes survive
    /// a restart (a reboot never forgets a hot target mid-decay), the hot
    /// BSS is skipped fail-closed before any lever work, and one decay
    /// tick re-admits it — tried again, striking with a fresh timestamp.
    /// Uses the dead-BSS driver variant: the unusable-evidence case real
    /// monitors hit on collisions/weak signal.
    #[test]
    fn blacklist_strikes_persist_across_restart_and_decay_re_admits() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let root = temp_root("blacklist");
        let cfg = CaptureConfig {
            state_dir: Some(root.clone()),
            ..Default::default()
        };

        // A ghost AP whose evidence is always unusable. Clients present so
        // the gate picks a stimulus lever — which fabricates nothing here.
        let mut aps = demo_aps();
        let ghost = FakeAp {
            bssid: "02:dd:ee:00:00:01".into(),
            ssid: "ghost".into(),
            channel: 3,
            pmf: false,
            clients: 2,
            crackable: true,
        };
        aps.push(ghost.clone());
        let mut oracle = ClosureBackend(demo_oracle(&aps));
        let dead = vec![ghost.bssid.clone()];

        // Boot 1: strikes land over two epochs, then the BSS goes hot.
        let mut driver = FakeRadioDriver::with_dead_bssids(aps.clone(), dead.clone());
        let mut engine = CaptureEngine::new();
        let mut bus = EventBus::new();
        let mut step = |engine: &mut CaptureEngine,
                        driver: &mut FakeRadioDriver,
                        bus: &mut EventBus,
                        now: u64| {
            engine
                .epoch(
                    &catalog,
                    &demo_arms(),
                    &ScopePolicy::default(),
                    &RetryPolicy::default(),
                    &cfg,
                    now,
                    driver,
                    &mut oracle,
                    bus,
                )
                .expect("epoch ok")
        };
        let r1 = step(&mut engine, &mut driver, &mut bus, T0);
        assert_eq!(r1.rejected, 1, "ghost's unusable evidence is rejected");
        assert_eq!(engine.blacklist.effective_weight(&ghost.bssid, T0), 1);
        let r2 = step(&mut engine, &mut driver, &mut bus, T0 + 300);
        assert_eq!(r2.rejected, 1);
        assert!(engine.blacklist.is_skipped(&ghost.bssid, T0 + 300), "hot");
        let r3 = step(&mut engine, &mut driver, &mut bus, T0 + 400);
        assert_eq!(r3.skipped_blacklisted, 1, "hot BSS skipped, fail closed");
        assert_eq!(r3.rejected, 0, "no lever spent on a hot target");
        drop(engine);

        // Boot 2: strikes reload from disk — no amnesia after a reboot.
        let mut engine2 = CaptureEngine::load(&root).expect("resume");
        assert_eq!(
            engine2.blacklist.effective_weight(&ghost.bssid, T0 + 400),
            2,
            "strikes persist across restart"
        );
        assert!(engine2.blacklist.is_skipped(&ghost.bssid, T0 + 400));

        // One decay tick (900 s) after the last strike re-admits the
        // ghost — and the live loop tries it again.
        assert!(!engine2.blacklist.is_skipped(&ghost.bssid, T0 + 400 + 900));
        let mut driver2 = FakeRadioDriver::with_dead_bssids(aps.clone(), dead);
        let mut bus2 = EventBus::new();
        let r4 = step(&mut engine2, &mut driver2, &mut bus2, T0 + 400 + 900);
        assert_eq!(r4.skipped_blacklisted, 0, "decay re-admits");
        assert_eq!(r4.rejected, 1, "re-admitted target is tried again");
        // And the fresh strike persisted too (2 carried + 1 new).
        let reloaded = CaptureEngine::load(&root).expect("reload");
        assert_eq!(
            reloaded
                .blacklist
                .effective_weight(&ghost.bssid, T0 + 400 + 900),
            3,
            "strike from the post-restart epoch persists"
        );
        std::fs::remove_dir_all(&root).ok();
    }
}
