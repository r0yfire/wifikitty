//! M1 headless capture engine (PROJECT_PLAN §8.3 / §9-M1).
//!
//! The multi-epoch L2 capture loop on the core spine: monitor scan →
//! pre-scan gating (decaying blacklist + hop schedule, [`crate::prescan`])
//! → PMF-aware lever work through the radio-driver seam
//! ([`crate::radio::RadioDriver`]) → verified acceptance (§8.3, no
//! false-positive XP) → durable manifests → async crack-sync (§8.5
//! backend pipeline: wpa-sec / potfile / manual, injected via
//! [`crate::crack_sync::CrackBackend`]) → targeting policy (skip-cracked,
//! never-captured backoff, rotated-PSK reverify —
//! [`crate::targeting`]) → reward/pet events (§8.7).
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

use crate::bandit::BanditState;
use crate::catalog::Catalog;
use crate::crack_sync::{CrackBackend, CrackOutcome};
use crate::dispatch::{
    self, Arms, Decision, DispatchRequest, DispatchState, RetryPolicy, ScopePolicy,
};
use crate::event_bus::{EngineEvent, EventBus};
use crate::genes::{Gene, GeneStore};
use crate::manifest::{CaptureQuality, ManifestEntry, ManifestState, ManifestStore};
use crate::prescan::{hop_schedule, prescan_gate, Blacklist, ChannelPolicy, GateDecision};
use crate::radio::{accept_capture, RadioDriver};
use crate::rewards::{RewardWeights, XP_PER_CRACK};
use crate::state_store::{store_at, EngineState, ENGINE_STATE_VERSION};
use crate::targeting::{BackoffPolicy, ReverifyPolicy};

/// Per-epoch bookkeeping returned to callers (demos, tests, future UI).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaptureEpochReport {
    pub scanned: usize,
    pub verified: usize,
    pub rejected: usize,
    pub skipped_blacklisted: usize,
    pub skipped_captured: usize,
    /// Never-captured backoff skips (§8.5): BSSes inside their retry
    /// delay window — no lever spent until the window expires.
    pub skipped_backoff: usize,
    /// Cracked rows put back in flight for rotated-PSK reverify (§8.5).
    pub reverify_started: usize,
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
    /// Never-captured backoff (§8.5, wifi-sapper ADR-0061): strategic
    /// patience over the tactical blacklist, durable across restarts.
    pub backoff: BackoffPolicy,
    /// Rotated-PSK reverify policy (§8.5, wifi-sapper ADR-0070/0072).
    pub reverify: ReverifyPolicy,
    /// L1 bandit state (§8.1 policy/decider fast lane, ADR-0004): per-target
    /// capture statistics + per-strategy UCB + crack corrections. Durable
    /// across restarts (§8.8 `bandit/`).
    pub bandit: BanditState,
    /// L2 gene store (§8.5 slow lane, ADR-0004): crack-validated strategy
    /// genes. Durable across restarts (§8.8 `genes/`).
    pub genes: GeneStore,
    /// Composite-reward weights (ADR-0004). Deployment configuration —
    /// provisioning wires user overrides (M5); the default is the shipped
    /// constant set and is contract-tested against the example config.
    pub weights: RewardWeights,
    /// Dispatch enforcement bookkeeping (rate windows, daily counts,
    /// per-target parent gating, retry cooldowns) — durable across
    /// restarts (§8.8 `state/dispatch_state.json`, m5 enforcement audit):
    /// a reboot never resets the daily transmit budget or short-circuits
    /// a cooldown on a buttonless device.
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
        let backoff = store.load_backoff()?.unwrap_or_default();
        let bandit = store.load_bandit()?.unwrap_or_default();
        let genes = store.load_genes()?.unwrap_or_default();
        let (xp, cracked_count) = match store.load_state()? {
            Some(s) => (s.xp, s.cracked_count),
            None => (0, 0),
        };
        // Dispatch enforcement bookkeeping reloads too (m5 enforcement
        // audit): the daily budget and cooldowns outlive the reboot.
        let dispatch_state = store.load_dispatch_state()?.unwrap_or_default();
        Ok(Self {
            manifest,
            blacklist,
            backoff,
            bandit,
            genes,
            dispatch_state,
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
        //    The gate — not this loop — owns skip-vs-lever decisions;
        //    the §8.5 targeting policy layers skip-cracked, reverify,
        //    and never-captured backoff on top of it.
        for channel in hop_schedule(&bsses, &cfg.channel_policy) {
            for bss in bsses.iter().filter(|b| b.channel == channel) {
                // Skip-cracked targeting (§8.5): verified material in
                // flight (submitted) is never re-levered — across epochs
                // and across restarts (the manifest is durable, so the
                // policy survives too). Cracked rows re-lever only when
                // reverify is due (rotated-PSK detection); reverify rows
                // are the re-capture pass itself.
                let row = self.manifest.get(&bss.bssid).cloned();
                if let Some(entry) = &row {
                    let reverify_due =
                        entry.state == ManifestState::Cracked && self.reverify.is_due(entry, now);
                    match entry.state {
                        ManifestState::Submitted => {
                            report.skipped_captured += 1;
                            bus.publish(EngineEvent::SkippedAlreadyCaptured {
                                bssid: bss.bssid.clone(),
                            });
                            continue;
                        }
                        ManifestState::Cracked if reverify_due => {
                            // Put the row back in flight and re-lever it
                            // this epoch (§8.5 reverify). The stored PSK
                            // rides the row as the rotation baseline.
                            if self.manifest.begin_reverify(&bss.bssid, now).is_ok() {
                                report.reverify_started += 1;
                                bus.publish(EngineEvent::ReverifyStarted {
                                    bssid: bss.bssid.clone(),
                                });
                            } else {
                                // Fail closed: never re-lever on an
                                // unrecorded reverify.
                                report.skipped_captured += 1;
                                bus.publish(EngineEvent::SkippedAlreadyCaptured {
                                    bssid: bss.bssid.clone(),
                                });
                                continue;
                            }
                        }
                        ManifestState::Cracked => {
                            report.skipped_captured += 1;
                            bus.publish(EngineEvent::SkippedAlreadyCaptured {
                                bssid: bss.bssid.clone(),
                            });
                            continue;
                        }
                        // Captured (re-attempt path) and Reverify
                        // (re-capture pass) both fall through to the
                        // gate + lever work below.
                        ManifestState::Captured | ManifestState::Reverify => {}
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
                        // Never-captured backoff (§8.5) — second filter,
                        // after the gate: a BSS the gate would capture
                        // but that has resisted repeatedly waits out its
                        // (growing, capped) retry window — strategic
                        // patience over the tactical decaying blacklist.
                        // Captured targets are exempt: the manifest owns
                        // them.
                        if row.is_none() && self.backoff.is_skipped(&bss.bssid, now) {
                            report.skipped_backoff += 1;
                            bus.publish(EngineEvent::SkippedBackoff {
                                bssid: bss.bssid.clone(),
                            });
                            continue;
                        }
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
                                // L1 telemetry (ADR-0004): the rejection
                                // informs the bandit (banks nothing) —
                                // attempts grow, successes do not.
                                self.bandit
                                    .note_attempt(&bss.bssid, lever.name(), false, 0.0, now);
                                // §8.5 targeting feedback: never-captured
                                // BSSes grow their backoff window; a
                                // failed reverify restores the crack with
                                // its PSK intact — fail closed, one bad
                                // capture never loses a known crack.
                                match self.manifest.get(&bss.bssid) {
                                    None => self.backoff.note_failure(&bss.bssid, now),
                                    Some(e) if e.state == ManifestState::Reverify => {
                                        let _ = self.manifest.reverify_restore(&bss.bssid, now);
                                    }
                                    Some(_) => {}
                                }
                                bus.publish(EngineEvent::CaptureRejected {
                                    bssid: bss.bssid.clone(),
                                });
                            }
                            Some(quality) => {
                                report.verified += 1;
                                self.blacklist.note_success(&bss.bssid);
                                self.backoff.note_success(&bss.bssid);
                                // L1 telemetry (ADR-0004): the verified
                                // attempt banks the composite telemetry
                                // term on the target and the strategy
                                // that pulled it.
                                self.bandit.note_attempt(
                                    &bss.bssid,
                                    lever.name(),
                                    true,
                                    self.weights.xp_per_capture as f64,
                                    now,
                                );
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
                let mut rotated = false;
                if let CrackOutcome::Cracked { psk: Some(psk), .. } = &outcome {
                    // Rotation detection (§8.5 reverify): a reverify
                    // crack whose PSK differs from the stored baseline
                    // rotated the key. The event never carries the PSK
                    // itself — the manifest stores it and the audit path
                    // redacts it (secrets hygiene, §8.6).
                    let baseline = self.manifest.get(&entry.bssid).and_then(|e| e.psk.clone());
                    rotated = baseline.as_deref().is_some_and(|old| old != psk);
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
                if rotated {
                    bus.publish(EngineEvent::PskRotated {
                        bssid: entry.bssid.clone(),
                    });
                }
            }
            // ADR-0004 learning corrections (crack-validated signal):
            // a confirmed crack retroactively boosts the target, banks
            // the crack-validated composite on the strategy that
            // produced the material, and crystallizes its gene (L1
            // fast lane + L2 slow lane consume the same evidence). A
            // conclusive negative decays the success estimate —
            // bounded, fail-closed learning.
            if cracked {
                let crack_reward = self.weights.xp_per_crack as f64;
                self.bandit.note_crack(&entry.bssid, crack_reward, now);
                if let Some(producer) = self.bandit.producer(&entry.bssid).map(str::to_string) {
                    self.bandit.credit_strategy(&producer, crack_reward);
                    self.genes.crystallize(&Gene {
                        id: producer,
                        params: serde_json::json!({}),
                        confidence: 0.0,
                        context: format!(
                            "quality={},pmf={}",
                            quality_name(entry.quality),
                            entry.pmf
                        ),
                        updated_epoch_s: now,
                    });
                }
            } else if matches!(outcome, CrackOutcome::Negative { .. }) {
                self.bandit.note_negative(&entry.bssid, now);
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
        store.save_backoff(&self.backoff)?;
        store.save_bandit(&self.bandit)?;
        store.save_genes(&self.genes)?;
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
        // §8.8 durability of the enforcement bookkeeping (m5 audit):
        // rate windows + daily counts + cooldowns survive the epoch.
        store.save_dispatch_state(&self.dispatch_state)?;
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
    use crate::crack_sync::{ClosureBackend, CrackSyncPipeline, ManualBackend};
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

    /// §7 seam contract (m5 enforcement audit): the capture engine's
    /// dispatch enforcement bookkeeping is durable — an epoch's spent
    /// rate/daily counters survive [`CaptureEngine::load`], so a reboot
    /// never resets the daily transmit budget (the engine-level denial
    /// semantics are pinned in `engine.rs`; this pins the capture-side
    /// wiring: engine → §8.8 store → engine).
    #[test]
    fn dispatch_enforcement_bookkeeping_durable_across_restart() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let root = temp_root("dispatch-durable");
        let cfg = CaptureConfig {
            state_dir: Some(root.clone()),
            ..Default::default()
        };
        let aps = demo_aps();
        let mut oracle = ClosureBackend(demo_oracle(&aps));

        // Boot 1: one epoch — the gate spends rate/daily budget per
        // dispatched lever action; then "power loss".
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
        let spent_daily = engine.dispatch_state.daily_counts.clone();
        let spent_windows = engine.dispatch_state.rate_windows.clone();
        assert!(
            !spent_daily.is_empty(),
            "the epoch dispatched through the gate (budget spent)"
        );
        assert!(!spent_windows.is_empty(), "rate windows recorded");
        drop(engine);
        drop(bus);

        // Boot 2: the enforcement bookkeeping reloads intact — a reboot
        // never resets the daily budget or short-circuits a cooldown.
        let reloaded = CaptureEngine::load(&root).expect("resume");
        assert_eq!(
            reloaded.dispatch_state.daily_counts, spent_daily,
            "daily counts survived the reboot"
        );
        assert_eq!(
            reloaded.dispatch_state.rate_windows, spent_windows,
            "rate windows survived the reboot"
        );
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
        // §8.5 layering: the first rejection opens a 900 s backoff
        // window — retries are paced strategically, not just by the
        // tactical blacklist decay.
        let r2 = step(&mut engine, &mut driver, &mut bus, T0 + 300);
        assert_eq!(r2.skipped_backoff, 1, "backoff window holds the ghost");
        assert_eq!(r2.rejected, 0, "no lever spent while cooling");
        // At backoff expiry the strike lands again (#2) and the BSS goes
        // hot on the blacklist (threshold 2).
        let r3 = step(&mut engine, &mut driver, &mut bus, T0 + 900);
        assert_eq!(r3.rejected, 1, "strike #2 lands when backoff expires");
        assert!(engine.blacklist.is_skipped(&ghost.bssid, T0 + 900), "hot");
        let r4 = step(&mut engine, &mut driver, &mut bus, T0 + 1_000);
        assert_eq!(r4.skipped_blacklisted, 1, "hot BSS skipped, fail closed");
        assert_eq!(r4.rejected, 0, "no lever spent on a hot target");
        drop(engine);

        // Boot 2: strikes reload from disk — no amnesia after a reboot.
        let mut engine2 = CaptureEngine::load(&root).expect("resume");
        assert_eq!(
            engine2.blacklist.effective_weight(&ghost.bssid, T0 + 1_000),
            2,
            "strikes persist across restart"
        );
        assert!(engine2.blacklist.is_skipped(&ghost.bssid, T0 + 1_000));

        // Blacklist decay cools the ghost one tick after the last strike
        // (T0+900 → past T0+1800), but the §8.5 backoff window (1800 s
        // from strike #2, grown by the failure streak) still holds it:
        // strategic patience outranks tactical decay, and the skip event
        // names the layer that is holding.
        assert!(!engine2.blacklist.is_skipped(&ghost.bssid, T0 + 1_900));
        let mut driver2 = FakeRadioDriver::with_dead_bssids(aps.clone(), dead.clone());
        let mut bus2 = EventBus::new();
        let r5 = step(&mut engine2, &mut driver2, &mut bus2, T0 + 1_900);
        assert_eq!(r5.skipped_blacklisted, 0, "blacklist decayed");
        assert_eq!(r5.skipped_backoff, 1, "backoff window still holds it");
        assert_eq!(r5.rejected, 0, "no lever spent while cooling");
        // Once the backoff window expires (strike #2 + 1800 s), the
        // target is tried again — and the fresh strike persists.
        let r6 = step(&mut engine2, &mut driver2, &mut bus2, T0 + 2_800);
        assert_eq!(r6.rejected, 1, "backoff expiry re-admits");
        // And the fresh strike persisted too (2 carried + 1 new).
        let reloaded = CaptureEngine::load(&root).expect("reload");
        assert_eq!(
            reloaded
                .blacklist
                .effective_weight(&ghost.bssid, T0 + 2_800),
            3,
            "strike from the post-restart epoch persists"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    /// §8.5 targeting seam contract (verification policy §7): a
    /// never-captured BSS that keeps resisting capture enters a growing,
    /// capped backoff window — levers are skipped inside the window
    /// (nothing wasted), re-tried when it expires, and the delay doubles
    /// per failure. Verified captures clear the record.
    #[test]
    fn backoff_paces_never_captured_targets() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let aps = demo_aps();
        let ghost = "02:aa:bb:00:00:03"; // lab-empty: dead evidence → rejected
        let cfg = CaptureConfig::default();
        let mut driver = FakeRadioDriver::with_dead_bssids(aps.clone(), vec![ghost.into()]);
        let mut oracle = ClosureBackend(|_: &str| false);
        let mut engine = CaptureEngine::new();
        let mut bus = EventBus::new();

        let epoch = |engine: &mut CaptureEngine,
                     driver: &mut FakeRadioDriver,
                     oracle: &mut dyn CrackBackend,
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
                    oracle,
                    bus,
                )
                .expect("epoch ok")
        };

        // Epoch 1: the ghost resists capture — the backoff record lands.
        let r1 = epoch(&mut engine, &mut driver, &mut oracle, &mut bus, T0);
        assert_eq!(r1.rejected, 1);
        assert_eq!(engine.backoff.failures(ghost), 1);
        assert_eq!(engine.backoff.delay_s(ghost), 900);
        assert_eq!(r1.verified, 2, "the other two demo APs captured fine");

        // Epoch 2 (+300 s): inside the window — no lever is spent.
        let r2 = epoch(&mut engine, &mut driver, &mut oracle, &mut bus, T0 + 300);
        assert_eq!(r2.skipped_backoff, 1);
        assert_eq!(r2.rejected, 0, "no lever spent inside the window");
        assert!(bus
            .events()
            .iter()
            .any(|e| matches!(e, EngineEvent::SkippedBackoff { bssid } if bssid == ghost)));

        // Epoch 3 (+900 s): window expired — retried, and failure #2
        // doubles the delay (strategic patience grows).
        let r3 = epoch(&mut engine, &mut driver, &mut oracle, &mut bus, T0 + 900);
        assert_eq!(r3.skipped_backoff, 0);
        assert_eq!(r3.rejected, 1);
        assert_eq!(engine.backoff.failures(ghost), 2);
        assert_eq!(engine.backoff.delay_s(ghost), 1_800, "delays double");

        // A verified capture clears the record (mesh-home captured in
        // epoch 1 and never entered backoff).
        assert_eq!(engine.backoff.failures("02:aa:bb:00:00:01"), 0);
    }

    /// §8.5 reverify seam contract: a cracked target whose interval
    /// elapsed is re-levered ([`EngineEvent::ReverifyStarted`]) and
    /// re-enters the crack pipeline; a same-PSK re-crack is a
    /// confirmation (no rotation event), a different-PSK re-crack fires
    /// [`EngineEvent::PskRotated`] and replaces the stored key. Every
    /// confirmed crack books exactly once.
    #[test]
    fn reverify_detects_rotation_and_reconfirms() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let aps = demo_aps();
        let mesh = "02:aa:bb:00:00:01";
        let cfg = CaptureConfig::default();
        let mut driver = FakeRadioDriver::new(aps.clone());
        let mut engine = CaptureEngine::new();
        let mut bus = EventBus::new();
        let interval = crate::targeting::DEFAULT_REVERIFY_INTERVAL_S;

        // The manual backend answers by BSSID; the test swaps PSKs
        // between epochs by rebuilding the pipeline (engine state is
        // durable — the backend is a per-epoch input).
        let pipeline_with = |psk: &str| {
            CrackSyncPipeline::new(vec![Box::new(
                ManualBackend::from_text(&format!(r#"{{"bssid":"{mesh}","psk":"{psk}"}}"#))
                    .expect("manual import"),
            )])
        };
        let epoch = |engine: &mut CaptureEngine,
                     driver: &mut FakeRadioDriver,
                     oracle: &mut CrackSyncPipeline,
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
                    oracle,
                    bus,
                )
                .expect("epoch ok")
        };

        // Epoch 1: capture → submit → crack with "pw-old".
        let mut p1 = pipeline_with("pw-old");
        let r1 = epoch(&mut engine, &mut driver, &mut p1, &mut bus, T0);
        assert_eq!(r1.cracked, 1);
        assert_eq!(
            engine.manifest.get(mesh).expect("mesh").psk.as_deref(),
            Some("pw-old")
        );
        assert_eq!(engine.xp, XP_PER_CRACK);

        // Epoch 2 (interval elapsed, PSK unchanged): reverify →
        // re-capture → re-crack with the same PSK — a confirmation, not
        // a rotation.
        let mut p2 = pipeline_with("pw-old");
        let r2 = epoch(&mut engine, &mut driver, &mut p2, &mut bus, T0 + interval);
        assert_eq!(r2.reverify_started, 1);
        assert_eq!(r2.cracked, 1, "re-confirmation is still a confirmed crack");
        assert_eq!(engine.xp, 2 * XP_PER_CRACK);
        assert!(
            !bus.events()
                .iter()
                .any(|e| matches!(e, EngineEvent::PskRotated { .. })),
            "same PSK is not a rotation"
        );

        // Epoch 3 (interval elapsed again, PSK rotated): PskRotated
        // fires and the stored key is replaced.
        let mut p3 = pipeline_with("pw-new");
        let r3 = epoch(
            &mut engine,
            &mut driver,
            &mut p3,
            &mut bus,
            T0 + 2 * interval,
        );
        assert_eq!(r3.reverify_started, 1);
        assert_eq!(r3.cracked, 1);
        assert!(bus
            .events()
            .iter()
            .any(|e| matches!(e, EngineEvent::PskRotated { bssid } if bssid == mesh)));
        assert_eq!(
            engine.manifest.get(mesh).expect("mesh").psk.as_deref(),
            Some("pw-new"),
            "the rotated key replaces the stored one"
        );
        assert_eq!(engine.xp, 3 * XP_PER_CRACK);
    }

    /// §8.5 fail-closed reverify: a reverify whose fresh capture fails
    /// verification restores the row to Cracked with its PSK intact — a
    /// known crack is never lost to one bad capture, and the target does
    /// not reverify again until the next interval.
    #[test]
    fn failed_reverify_restores_crack_fail_closed() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let aps = demo_aps();
        let mesh = "02:aa:bb:00:00:01";
        let cfg = CaptureConfig::default();
        let mut engine = CaptureEngine::new();
        let mut bus = EventBus::new();
        let interval = crate::targeting::DEFAULT_REVERIFY_INTERVAL_S;

        let pipeline_with = |psk: &str| {
            CrackSyncPipeline::new(vec![Box::new(
                ManualBackend::from_text(&format!(r#"{{"bssid":"{mesh}","psk":"{psk}"}}"#))
                    .expect("manual import"),
            )])
        };

        // Epoch 1: crack mesh with "pw-old" (healthy driver).
        let mut driver = FakeRadioDriver::new(aps.clone());
        let mut p1 = pipeline_with("pw-old");
        let r1 = engine
            .epoch(
                &catalog,
                &demo_arms(),
                &ScopePolicy::default(),
                &RetryPolicy::default(),
                &cfg,
                T0,
                &mut driver,
                &mut p1,
                &mut bus,
            )
            .expect("epoch 1");
        assert_eq!(r1.cracked, 1);

        // Epoch 2 (interval elapsed): the ghost driver kills mesh —
        // reverify starts, the re-capture is rejected, the row restores.
        let mut dead = FakeRadioDriver::with_dead_bssids(aps.clone(), vec![mesh.into()]);
        let mut p2 = pipeline_with("pw-old"); // never consulted: rejected pre-submit
        let r2 = engine
            .epoch(
                &catalog,
                &demo_arms(),
                &ScopePolicy::default(),
                &RetryPolicy::default(),
                &cfg,
                T0 + interval,
                &mut dead,
                &mut p2,
                &mut bus,
            )
            .expect("epoch 2");
        assert_eq!(r2.reverify_started, 1);
        assert_eq!(r2.rejected, 1);
        assert_eq!(r2.cracked, 0);
        assert!(bus
            .events()
            .iter()
            .any(|e| matches!(e, EngineEvent::ReverifyStarted { .. })));
        let row = engine.manifest.get(mesh).expect("mesh");
        assert_eq!(row.state, ManifestState::Cracked, "restored, fail closed");
        assert_eq!(row.psk.as_deref(), Some("pw-old"), "PSK intact");
        assert_eq!(engine.xp, XP_PER_CRACK, "no XP for a failed reverify");

        // Epoch 3 (+100 s): restored and not due — skipped, no lever.
        let mut driver2 = FakeRadioDriver::new(aps.clone());
        let mut p3 = pipeline_with("pw-new");
        let r3 = engine
            .epoch(
                &catalog,
                &demo_arms(),
                &ScopePolicy::default(),
                &RetryPolicy::default(),
                &cfg,
                T0 + interval + 100,
                &mut driver2,
                &mut p3,
                &mut bus,
            )
            .expect("epoch 3");
        assert_eq!(r3.reverify_started, 0, "not due again yet");
        assert_eq!(r3.verified, 0);
        assert_eq!(r3.skipped_captured, 3, "mesh restored + others in flight");
        assert_eq!(
            engine.manifest.get(mesh).expect("mesh").state,
            ManifestState::Cracked
        );
    }

    /// ADR-0004 learning seam contract (verification policy §7): crack
    /// outcomes correct the L1 bandit and crystallize L2 genes — the
    /// crack-validated signal is the *only* thing that crystallizes,
    /// conclusive negatives decay success estimates (bounded), and the
    /// credits land on the producing strategy with the configured
    /// weights. Reverify re-cracks re-validate the gene (confidence
    /// rises, no rotation event for the same PSK).
    #[test]
    fn crack_outcomes_correct_bandit_and_crystallize_genes() {
        use crate::genes::{CRYSTALLIZE_STEP, GENE_BIRTH_CONFIDENCE};

        let catalog = Catalog::load_generated().expect("generated catalog");
        let aps = demo_aps();
        let mesh = "02:aa:bb:00:00:01";
        let cfg = CaptureConfig::default();
        let mut engine = CaptureEngine::new();
        // Weights are real configuration flowing into the corrections,
        // not decoration (the example-config contract pins the defaults).
        engine.weights.xp_per_crack = 500;
        let mut bus = EventBus::new();
        let interval = crate::targeting::DEFAULT_REVERIFY_INTERVAL_S;

        // ManualBackend knows only mesh: its crack, cafe/lab conclusive
        // negatives (unknown BSSID → Negative, fail closed).
        let pipeline = |psk: &str| {
            CrackSyncPipeline::new(vec![Box::new(
                ManualBackend::from_text(&format!(r#"{{"bssid":"{mesh}","psk":"{psk}"}}"#))
                    .expect("manual import"),
            )])
        };
        let epoch = |engine: &mut CaptureEngine,
                     driver: &mut FakeRadioDriver,
                     oracle: &mut CrackSyncPipeline,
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
                    oracle,
                    bus,
                )
                .expect("epoch ok")
        };

        // Epoch 1: all three demo APs capture; mesh cracks, cafe/lab go
        // negative. Telemetry banks on target+strategy; the crack banks
        // 500 on both and crystallizes the producing strategy's gene.
        let mut driver = FakeRadioDriver::new(aps.clone());
        let mut p1 = pipeline("pw-mesh");
        let r1 = epoch(&mut engine, &mut driver, &mut p1, &mut bus, T0);
        assert_eq!(r1.verified, 3);
        assert_eq!(r1.cracked, 1);
        assert_eq!(engine.xp, XP_PER_CRACK, "XP stream untouched by weights");

        // L1: the crack retroactively boosts mesh; the never-cracked
        // cafe material decays (bounded: one success step per negative).
        let m = engine.bandit.target(mesh).expect("mesh row");
        assert_eq!((m.attempts, m.successes, m.cracks), (1, 1, 1));
        assert!(
            (m.reward_sum - 510.0).abs() < 1e-9,
            "telemetry 10 + crack 500 banked: {}",
            m.reward_sum
        );
        let cafe = "02:aa:bb:00:00:02";
        let c = engine.bandit.target(cafe).expect("cafe row");
        assert_eq!(c.successes, 0, "never-cracked success decayed");
        assert_eq!(c.negatives, 1);
        assert!(m.score() > c.score(), "crack boosts the ranking");

        // Provenance: the producing strategy banked the same credits,
        // and its gene crystallized in the mesh's context.
        let producer = engine.bandit.producer(mesh).expect("producer").to_string();
        let ps = engine.bandit.strategy(&producer).expect("strategy row");
        assert!(
            (ps.reward_sum - 510.0).abs() < 1e-9,
            "strategy credit follows the weights: {}",
            ps.reward_sum
        );
        assert_eq!(
            engine.genes.len(),
            1,
            "only the cracked material crystallizes"
        );
        let gene = engine.genes.get(&producer).expect("gene");
        assert_eq!(gene.confidence, GENE_BIRTH_CONFIDENCE);
        assert_eq!(gene.context, "quality=eapol,pmf=false");

        // Epoch 2 (reverify due, same PSK): the re-crack re-validates —
        // gene confidence rises, no rotation, cafe/lab stay skipped
        // (negative left them Submitted: replay, not loss).
        let mut p2 = pipeline("pw-mesh");
        let r2 = epoch(&mut engine, &mut driver, &mut p2, &mut bus, T0 + interval);
        assert_eq!(r2.reverify_started, 1);
        assert_eq!(r2.cracked, 1);
        assert_eq!(r2.skipped_captured, 2);
        let m2 = engine.bandit.target(mesh).expect("mesh row");
        assert_eq!(m2.cracks, 2);
        assert!(
            (m2.reward_sum - 1_020.0).abs() < 1e-9,
            "second crack re-banks: {}",
            m2.reward_sum
        );
        let gene2 = engine.genes.get(&producer).expect("gene");
        assert!(
            (gene2.confidence - (GENE_BIRTH_CONFIDENCE + CRYSTALLIZE_STEP)).abs() < 1e-9,
            "crack-validated re-validation raises confidence: {}",
            gene2.confidence
        );
        assert!(
            !bus.events()
                .iter()
                .any(|e| matches!(e, EngineEvent::PskRotated { .. })),
            "same PSK is not a rotation"
        );
    }

    /// §8.8 durability seam contract: L1/L2 learning state survives a
    /// restart (no amnesia — learning is as durable as the manifest),
    /// and a corrupt learning record fails closed like every other one.
    #[test]
    fn learning_state_survives_restart_fail_closed() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let aps = demo_aps();
        let mesh = "02:aa:bb:00:00:01";
        let cafe = "02:aa:bb:00:00:02";
        let root = temp_root("bandit-genes");
        let cfg = CaptureConfig {
            state_dir: Some(root.clone()),
            ..Default::default()
        };

        // Epoch 1: mesh cracks, cafe goes negative — corrections land.
        let mut engine = CaptureEngine::new();
        let mut driver = FakeRadioDriver::new(aps.clone());
        let mut bus = EventBus::new();
        let mut p1 = CrackSyncPipeline::new(vec![Box::new(
            ManualBackend::from_text(&format!(r#"{{"bssid":"{mesh}","psk":"pw-mesh"}}"#))
                .expect("manual import"),
        )]);
        engine
            .epoch(
                &catalog,
                &demo_arms(),
                &ScopePolicy::default(),
                &RetryPolicy::default(),
                &cfg,
                T0,
                &mut driver,
                &mut p1,
                &mut bus,
            )
            .expect("epoch 1");
        let producer = engine.bandit.producer(mesh).expect("producer").to_string();
        drop(engine);

        // Boot 2: learning reloads — boosts, decays, provenance, genes.
        let reloaded = CaptureEngine::load(&root).expect("resume");
        let m = reloaded.bandit.target(mesh).expect("mesh row");
        assert_eq!(m.cracks, 1, "crack corrections persist");
        assert_eq!(reloaded.bandit.producer(mesh), Some(producer.as_str()));
        assert_eq!(
            reloaded.bandit.target(cafe).expect("cafe row").successes,
            0,
            "bounded decay persists"
        );
        let gene = reloaded.genes.get(&producer).expect("gene");
        assert_eq!(gene.context, "quality=eapol,pmf=false");
        assert_eq!(reloaded.xp, XP_PER_CRACK);

        // Fail closed: a corrupt learning record is an error, never a
        // silent reset to zero learning.
        std::fs::write(reloaded_bandit_path(&root), "{broken\n").expect("corrupt");
        assert!(
            CaptureEngine::load(&root).is_err(),
            "corrupt bandit fails closed"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    fn reloaded_bandit_path(root: &std::path::Path) -> std::path::PathBuf {
        crate::state_store::StateStore::new(root).bandit_path()
    }

    /// §9-M2 exit contract (verification policy §7): the full reward
    /// loop end-to-end on the host — capture → submit → crack (local
    /// fake backend) → reward events → pet ledger + learning
    /// corrections, with a measurable strategy shift across epochs.
    /// Pet XP accrues from cracks exactly once per crack; the ledger
    /// rides the spine as a pure observer and agrees with the engine's
    /// books at every epoch boundary.
    #[test]
    fn reward_loop_e2e_capture_to_pet_xp_and_strategy_shift() {
        use crate::genes::{CRYSTALLIZE_STEP, GENE_BIRTH_CONFIDENCE};
        use crate::rewards::RewardLedger;
        use std::sync::{Arc, Mutex};

        let catalog = Catalog::load_generated().expect("generated catalog");
        let aps = demo_aps();
        let mesh = "02:aa:bb:00:00:01";
        let cafe = "02:aa:bb:00:00:02";
        let cfg = CaptureConfig::default();
        let mut engine = CaptureEngine::new();
        let mut bus = EventBus::new();
        let ledger = Arc::new(Mutex::new(RewardLedger::default()));
        {
            let sink = ledger.clone();
            bus.subscribe(move |event: &EngineEvent| {
                sink.lock().expect("ledger").consume(event, T0)
            });
        }
        let interval = crate::targeting::DEFAULT_REVERIFY_INTERVAL_S;
        let pipeline = |psk: &str| {
            CrackSyncPipeline::new(vec![Box::new(
                ManualBackend::from_text(&format!(r#"{{"bssid":"{mesh}","psk":"{psk}"}}"#))
                    .expect("manual import"),
            )])
        };
        let epoch = |engine: &mut CaptureEngine,
                     driver: &mut FakeRadioDriver,
                     oracle: &mut CrackSyncPipeline,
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
                    oracle,
                    bus,
                )
                .expect("epoch ok")
        };

        // Epoch 1: capture → submit → crack mesh (local backend); the
        // cafe material goes conclusive-negative.
        let mut driver = FakeRadioDriver::new(aps.clone());
        let mut p1 = pipeline("pw-demo");
        let r1 = epoch(&mut engine, &mut driver, &mut p1, &mut bus, T0);
        assert_eq!((r1.verified, r1.submitted, r1.cracked), (3, 3, 1));

        // The pet ledger accrues XP from the crack — exactly once, in
        // its own stream, with the themed kill-feed entry.
        let book1 = ledger.lock().expect("ledger");
        assert_eq!(book1.xp, XP_PER_CRACK, "pet XP accrues from cracks");
        assert_eq!(book1.composite_delta, XP_PER_CRACK);
        assert_eq!(book1.cracks, 1);
        assert_eq!(book1.kill_feed.len(), 1);
        assert!(book1.kill_feed[0].reason.contains("mesh-home"));
        drop(book1);

        // Learning corrections landed: the crack-validated target ranks
        // first; the never-cracked cafe material decayed.
        let rank1 = engine.bandit.rank();
        assert_eq!(rank1[0].0, mesh, "crack-validated target ranks first");
        assert_eq!(engine.bandit.target(cafe).expect("cafe").successes, 0);
        let producer = engine.bandit.producer(mesh).expect("producer").to_string();
        let conf1 = engine.genes.get(&producer).expect("gene").confidence;
        assert_eq!(
            conf1, GENE_BIRTH_CONFIDENCE,
            "gene born at birth confidence"
        );

        // Epoch 2 (reverify due): the re-crack confirms — XP accrues
        // again (real work, bounded by the reverify interval) and the
        // ledger still agrees with the engine's books.
        let mut p2 = pipeline("pw-demo");
        let r2 = epoch(&mut engine, &mut driver, &mut p2, &mut bus, T0 + interval);
        assert_eq!((r2.reverify_started, r2.cracked), (1, 1));
        let book2 = ledger.lock().expect("ledger");
        assert_eq!(book2.xp, 2 * XP_PER_CRACK);
        assert_eq!(book2.composite_delta, 2 * XP_PER_CRACK);
        assert_eq!(book2.cracks, 2);
        assert_eq!(book2.kill_feed.len(), 2);
        drop(book2);
        assert_eq!(
            engine.xp,
            2 * XP_PER_CRACK,
            "no double-count across streams"
        );
        assert_eq!(engine.cracked_count, 2);

        // Measurable strategy shift across epochs: the gene's
        // crack-validated confidence rose and the producing strategy
        // banked telemetry + crack credits (10 + 100 per epoch).
        let conf2 = engine.genes.get(&producer).expect("gene").confidence;
        assert!(
            (conf2 - (GENE_BIRTH_CONFIDENCE + CRYSTALLIZE_STEP)).abs() < 1e-9,
            "re-validation raises confidence: {conf2}"
        );
        let ps = engine.bandit.strategy(&producer).expect("strategy");
        assert!(
            (ps.reward_sum - 220.0).abs() < 1e-9,
            "strategy credits bank: {}",
            ps.reward_sum
        );
        assert_eq!(engine.bandit.rank()[0].0, mesh, "ranking holds");
    }
}
