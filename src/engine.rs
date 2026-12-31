//! Post-join orchestrator engine — the "Bjorn layer" (PROJECT_PLAN §8.4),
//! running on the core spine: typed [`EventBus`] events out (§8.1),
//! versioned state + redacted audit persistence (§8.8) via
//! [`crate::state_store`].
//!
//! The autonomous loop that runs after a network join: scheduled discovery
//! → per-host identify → scheduled vuln assessment → armed brute-force
//! sweep (every gate in [`crate::dispatch`] enforced — the engine never
//! bypasses the single dispatch path) → exfil children on crack → loot /
//! findings bookkeeping → idle rescan. Pure and deterministic: the clock,
//! the network view (scan results), and the crack outcome are all injected,
//! so the whole loop is host-testable with zero hardware. Real M3 drivers
//! (radio join, ARP discovery, service connectors) slot in behind these
//! inputs without touching the loop.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use crate::catalog::Catalog;
use crate::dispatch::{
    self, Arms, Decision, DispatchRequest, DispatchState, RetryPolicy, ScopePolicy,
};
use crate::event_bus::{EngineEvent, EventBus};
use crate::join::JoinState;
use crate::rewards::XP_PER_SERVICE_CRACK;
use crate::sim::FakeHost;
use crate::state_store::{store_at, EngineState, ENGINE_STATE_VERSION};

/// Bjorn parity defaults (config/shared_config.json): rescan every 180 s,
/// vuln re-assessment every 900 s.
pub const DEFAULT_SCAN_INTERVAL_S: u64 = 180;
pub const DEFAULT_VULN_INTERVAL_S: u64 = 900;

#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Rescan cadence (Bjorn `scan_interval`).
    pub scan_interval_s: u64,
    /// Per-host vuln re-assessment cadence (Bjorn `scan_vuln_interval`).
    pub vuln_interval_s: u64,
    /// Subnet swept by `network.discover_hosts`.
    pub cidr: String,
    pub rate_limit_per_min: u32,
    pub daily_budget: u32,
    /// Optional directory for JSONL loot/findings persistence (§8.8 loot
    /// taxonomy: `loot.jsonl` + `findings.jsonl`). `None` = memory only.
    pub loot_dir: Option<PathBuf>,
    /// Optional §8.8 data root (`/var/lib/wifikitty` on device): persists
    /// the versioned engine state (`state/engine_state.json`) and the
    /// redacted audit ring (`logs/audit.jsonl`) every epoch. `None` =
    /// memory only.
    pub state_dir: Option<PathBuf>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            scan_interval_s: DEFAULT_SCAN_INTERVAL_S,
            vuln_interval_s: DEFAULT_VULN_INTERVAL_S,
            cidr: "10.0.0.0/24".into(),
            rate_limit_per_min: 30,
            daily_budget: 1_000,
            loot_dir: None,
            state_dir: None,
        }
    }
}

/// Brute-forceable services in the catalog: (action id, service, port).
/// The port doubles as the scan-port the port-condition gate verifies.
pub const SERVICES: &[(&str, &str, u16)] = &[
    ("attack.bruteforce_ssh", "ssh", 22),
    ("attack.bruteforce_ftp", "ftp", 21),
    ("attack.bruteforce_smb", "smb", 445),
    ("attack.bruteforce_telnet", "telnet", 23),
    ("attack.bruteforce_rdp", "rdp", 3389),
    ("attack.bruteforce_sql", "sql", 1433),
];

/// Deterministic demo crack oracle matching [`crate::sim::demo_hosts`]:
/// the labbox yields SSH, the NAS yields FTP+SMB.
pub fn demo_oracle(host: &str, service: &str) -> bool {
    matches!(
        (host, service),
        ("10.0.0.52", "ssh") | ("10.0.0.31", "ftp") | ("10.0.0.31", "smb")
    )
}

/// Autonomous post-join loop state. All scheduling is against the injected
/// clock; all action decisions go through the one dispatch gate.
#[derive(Debug, Default)]
pub struct Orchestrator {
    pub state: DispatchState,
    /// The STA link state the attack loop gates on (parity row 1:
    /// Bjorn's `is_wifi_connected()`). Folded from the join-driver's
    /// event stream by [`crate::join::JoinLedger`]; `Default` = not
    /// joined (fail closed: an unknown link never unblocks the loop).
    pub join: JoinState,
    last_scan: Option<u64>,
    last_vuln: HashMap<String, u64>,
    pub identified: HashSet<String>,
    /// (host, service) pairs already cracked — the skip-cracked targeting
    /// policy (§8.5): cracked targets are never re-attacked.
    cracked_set: HashSet<(String, String)>,
    pub xp: i32,
    /// (loot path, bytes) — §8.8 loot taxonomy.
    pub loot: Vec<(String, u64)>,
    /// (host, vuln count) findings per assessment.
    pub findings: Vec<(String, u32)>,
    /// (host, service) credentials cracked, in order.
    pub cracked: Vec<(String, String)>,
    /// Bus events already written to the audit ring (incremental audit).
    audited_upto: usize,
}

#[allow(clippy::too_many_arguments)]
impl Orchestrator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Run one orchestrator epoch at `now`. `hosts` is the current network
    /// view (what discovery/ARP would report); `oracle` decides whether a
    /// credential attempt succeeds. Publishes typed events on `bus`;
    /// persists loot / findings JSONL when [`EngineConfig::loot_dir`] is
    /// set and the versioned state + audit ring when
    /// [`EngineConfig::state_dir`] is set.
    pub fn step(
        &mut self,
        catalog: &Catalog,
        arms: &Arms,
        scope: &ScopePolicy,
        retry: &RetryPolicy,
        cfg: &EngineConfig,
        now: u64,
        hosts: &[FakeHost],
        oracle: &dyn Fn(&str, &str) -> bool,
        bus: &mut EventBus,
    ) -> Result<(), String> {
        // 0. WiFi-join gate (parity row 1, Bjorn `is_wifi_connected()`):
        //    nothing downstream may run without a STA link. The gate
        //    state is folded from the join-driver's events (§8.4/§8.6);
        //    blocked epochs are auditable, never silent.
        if !self.join.is_joined() {
            bus.publish(EngineEvent::JoinGateBlocked {
                reason: format!("STA link down (mode={})", self.join.mode),
            });
            return self.persist(cfg, bus, now, arms);
        }

        // 1. Scheduled discovery (Bjorn scan_interval). No inventory → the
        //    epoch ends: nothing downstream may run without a scan.
        let scan_due = self
            .last_scan
            .is_none_or(|t| now >= t.saturating_add(cfg.scan_interval_s));
        if scan_due {
            let ok = self.gate(
                catalog,
                arms,
                scope,
                retry,
                cfg,
                now,
                None,
                "network.discover_hosts",
                serde_json::json!({"cidr": cfg.cidr, "max_hosts": 64}),
                bus,
            );
            if !ok {
                return self.persist(cfg, bus, now, arms);
            }
            self.last_scan = Some(now);
            bus.publish(EngineEvent::HostsDiscovered { hosts: hosts.len() });
        }

        // 2. Identify pass (source of per-target parent success).
        for h in hosts {
            if self.identified.contains(&h.ip) {
                continue;
            }
            if self.gate(
                catalog,
                arms,
                scope,
                retry,
                cfg,
                now,
                Some(&h.open_ports),
                "attack.identify_services",
                serde_json::json!({"host": h.ip}),
                bus,
            ) {
                self.state
                    .note_success("attack.identify_services", &h.ip, now);
                self.identified.insert(h.ip.clone());
            }
        }

        // 3. Scheduled vuln assessment (per-host cadence, Bjorn pattern).
        for h in hosts {
            if !self.identified.contains(&h.ip) {
                continue;
            }
            let due = self
                .last_vuln
                .get(&h.ip)
                .is_none_or(|t| now >= t.saturating_add(cfg.vuln_interval_s));
            if due
                && self.gate(
                    catalog,
                    arms,
                    scope,
                    retry,
                    cfg,
                    now,
                    Some(&h.open_ports),
                    "attack.vuln_scan",
                    serde_json::json!({"host": h.ip, "profile": "quick"}),
                    bus,
                )
            {
                self.last_vuln.insert(h.ip.clone(), now);
                self.findings.push((h.ip.clone(), h.vulns));
                bus.publish(EngineEvent::VulnFindings {
                    host: h.ip.clone(),
                    count: h.vulns,
                });
            }
        }

        // 4. Armed brute-force sweep + exfil children on crack.
        for &(action, service, port) in SERVICES {
            for h in hosts {
                if !self.identified.contains(&h.ip) {
                    continue;
                }
                // Skip-cracked targeting policy (§8.5).
                if self
                    .cracked_set
                    .contains(&(h.ip.clone(), service.to_string()))
                {
                    continue;
                }
                let allowed = self.gate(
                    catalog,
                    arms,
                    scope,
                    retry,
                    cfg,
                    now,
                    Some(&h.open_ports),
                    action,
                    serde_json::json!({
                        "host": h.ip,
                        "port": port,
                        "wordlist": "small"
                    }),
                    bus,
                );
                if !allowed {
                    continue;
                }
                if oracle(&h.ip, service) {
                    self.state.note_success(action, &h.ip, now);
                    self.cracked_set.insert((h.ip.clone(), service.to_string()));
                    self.cracked.push((h.ip.clone(), service.to_string()));
                    self.xp += XP_PER_SERVICE_CRACK;
                    bus.publish(EngineEvent::ServiceCracked {
                        host: h.ip.clone(),
                        service,
                    });
                    bus.publish(EngineEvent::PetXp {
                        amount: XP_PER_SERVICE_CRACK,
                        reason: format!("service credential cracked: {service}@{}", h.ip),
                    });
                    // Exfil child: parent gate satisfied per-target above.
                    let path = format!("/loot/data_stolen/{service}@{}", h.ip);
                    if self.gate(
                        catalog,
                        arms,
                        scope,
                        retry,
                        cfg,
                        now,
                        None,
                        "attack.exfil_file",
                        serde_json::json!({
                            "host": h.ip,
                            "path": path,
                            "max_bytes": 1_048_576
                        }),
                        bus,
                    ) {
                        let bytes = 64u64;
                        self.loot.push((path.clone(), bytes));
                        bus.publish(EngineEvent::LootRecorded { path, bytes });
                    }
                } else {
                    self.state.note_failure(action, &h.ip, now);
                }
            }
        }

        self.persist(cfg, bus, now, arms)
    }

    /// One dispatch-gate call — the engine's only path to "allowed".
    #[allow(clippy::too_many_arguments)]
    fn gate(
        &mut self,
        catalog: &Catalog,
        arms: &Arms,
        scope: &ScopePolicy,
        retry: &RetryPolicy,
        cfg: &EngineConfig,
        now: u64,
        open_ports: Option<&[u16]>,
        action: &str,
        params: serde_json::Value,
        bus: &mut EventBus,
    ) -> bool {
        let req = DispatchRequest {
            action_id: action,
            params: serde_json::from_value(params).expect("engine params are valid JSON"),
            ssid: None,
            rssi: None,
            open_ports,
        };
        match dispatch::check(
            catalog,
            arms,
            scope,
            retry,
            &mut self.state,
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

    /// Durability at epoch end (§8.8): deterministic loot/findings JSONL
    /// overwrite (real deployments append under engine management) plus
    /// the versioned engine state and the redacted audit ring when a
    /// state root is configured. Audit is incremental: only bus events
    /// since the last persisted epoch are written.
    #[allow(clippy::too_many_arguments)]
    fn persist(
        &mut self,
        cfg: &EngineConfig,
        bus: &EventBus,
        now: u64,
        arms: &Arms,
    ) -> Result<(), String> {
        if let Some(dir) = &cfg.loot_dir {
            std::fs::create_dir_all(dir).map_err(|e| format!("loot_dir: {e}"))?;
            let loot_lines: Vec<String> = self
                .loot
                .iter()
                .map(|(path, bytes)| {
                    serde_json::to_string(&serde_json::json!({
                        "kind": "stolen",
                        "path": path,
                        "bytes": bytes,
                    }))
                    .expect("serialization")
                })
                .collect();
            std::fs::write(dir.join("loot.jsonl"), loot_lines.join("\n") + "\n")
                .map_err(|e| format!("loot.jsonl: {e}"))?;
            let finding_lines: Vec<String> = self
                .findings
                .iter()
                .map(|(host, count)| {
                    serde_json::to_string(&serde_json::json!({
                        "kind": "vuln",
                        "host": host,
                        "count": count,
                    }))
                    .expect("serialization")
                })
                .collect();
            std::fs::write(dir.join("findings.jsonl"), finding_lines.join("\n") + "\n")
                .map_err(|e| format!("findings.jsonl: {e}"))?;
        }
        if let Some(root) = &cfg.state_dir {
            let store = store_at(root);
            let mut arm_names: Vec<String> = arms.armed.iter().cloned().collect();
            arm_names.sort();
            let state = EngineState {
                version: ENGINE_STATE_VERSION,
                arms: arm_names,
                pause_reason: None,
                updated_epoch_s: now,
                xp: self.xp,
                cracked_count: self.cracked.len(),
            };
            store.save_state(&state)?;
            for event in bus.events_since(self.audited_upto) {
                store.audit(event)?;
            }
            self.audited_upto = bus.events().len();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;
    use crate::rewards::RewardLedger;
    use crate::sim::{demo_hosts, parity_arms, DEMO_NOW_EPOCH_S};
    use crate::state_store::StateStore;
    use std::sync::{Arc, Mutex};

    const T0: u64 = DEMO_NOW_EPOCH_S;

    fn scope() -> ScopePolicy {
        ScopePolicy {
            deny_hosts: vec!["10.0.0.9".into()],
            ..ScopePolicy::default()
        }
    }

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wifikitty-engine-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    fn run_three_epochs(catalog: &Catalog, cfg: &EngineConfig) -> (Orchestrator, Vec<EngineEvent>) {
        let mut orch = Orchestrator::new();
        orch.join = JoinState::joined("mesh-home"); // joined precondition
        let mut bus = EventBus::new();
        let hosts = demo_hosts();
        let arms = parity_arms();
        let retry = RetryPolicy::default();
        // Epoch 1: full sweep. Epoch 2: idle tick (intervals not due).
        // Epoch 3: rescan due.
        for now in [T0, T0 + 1, T0 + DEFAULT_SCAN_INTERVAL_S] {
            orch.step(
                catalog,
                &arms,
                &scope(),
                &retry,
                cfg,
                now,
                &hosts,
                &demo_oracle,
                &mut bus,
            )
            .expect("epoch ok");
        }
        (orch, bus.events().to_vec())
    }

    #[test]
    fn engine_runs_scheduled_post_join_loop() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let cfg = EngineConfig::default();
        let (orch, events) = run_three_epochs(&catalog, &cfg);
        // Cracks follow the oracle, exactly once each (skip-cracked policy).
        assert!(orch
            .cracked
            .contains(&("10.0.0.52".to_string(), "ssh".into())));
        assert!(orch
            .cracked
            .contains(&("10.0.0.31".to_string(), "ftp".into())));
        assert!(orch
            .cracked
            .contains(&("10.0.0.31".to_string(), "smb".into())));
        assert_eq!(
            orch.cracked.len(),
            3,
            "no duplicate attacks on cracked targets"
        );
        assert_eq!(orch.xp, 3 * XP_PER_SERVICE_CRACK);
        // One loot record per crack (exfil child fired).
        assert_eq!(orch.loot.len(), 3);
        // Findings recorded for the identified, non-blacklisted hosts.
        assert!(!orch.findings.is_empty());
        // Scan scheduling: exactly two discovery passes across three epochs.
        let scans = events
            .iter()
            .filter(|e| matches!(e, EngineEvent::HostsDiscovered { .. }))
            .count();
        assert_eq!(scans, 2, "rescan only when the interval is due");
        // Idle epoch exercised the retry cooldown on the failed telnet.
        assert!(events.iter().any(|e| matches!(
            e,
            EngineEvent::DispatchDenied { action, reason }
                if action == "attack.bruteforce_telnet" && reason.contains("cooldown")
        )));
    }

    #[test]
    fn engine_never_touches_blacklisted_hosts() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let mut orch = Orchestrator::new();
        orch.join = JoinState::joined("mesh-home");
        let mut bus = EventBus::new();
        orch.step(
            &catalog,
            &parity_arms(),
            &scope(),
            &RetryPolicy::default(),
            &EngineConfig::default(),
            T0,
            &demo_hosts(),
            &demo_oracle,
            &mut bus,
        )
        .expect("epoch ok");
        assert!(!orch.identified.contains("10.0.0.9"));
        assert!(!orch.cracked.iter().any(|(h, _)| h == "10.0.0.9"));
        // The blacklist denial itself is observable.
        assert!(bus.events().iter().any(|e| matches!(
            e,
            EngineEvent::DispatchDenied { reason, .. } if reason.contains("blacklisted")
        )));
    }

    #[test]
    fn engine_persists_loot_and_findings_jsonl() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let dir = temp_root("loot");
        let cfg = EngineConfig {
            loot_dir: Some(dir.join("loot")),
            ..EngineConfig::default()
        };
        let mut orch = Orchestrator::new();
        orch.join = JoinState::joined("mesh-home");
        let mut bus = EventBus::new();
        orch.step(
            &catalog,
            &parity_arms(),
            &scope(),
            &RetryPolicy::default(),
            &cfg,
            T0,
            &demo_hosts(),
            &demo_oracle,
            &mut bus,
        )
        .expect("epoch ok");
        let loot =
            std::fs::read_to_string(dir.join("loot").join("loot.jsonl")).expect("loot.jsonl");
        let lines: Vec<serde_json::Value> = loot
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("valid JSONL"))
            .collect();
        assert_eq!(lines.len(), orch.loot.len());
        assert!(lines.iter().all(|v| v["kind"] == "stolen"));
        let findings =
            std::fs::read_to_string(dir.join("loot").join("findings.jsonl")).expect("findings");
        assert!(!findings.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// §7/§8.1 wiring contract (the seam this task exists for): engine
    /// events flow through the bus into the reward/pet consumer and the
    /// state consumer — ledger XP/kill-feed match the orchestrator's own
    /// books, the versioned state file matches, and every published event
    /// lands in the redacted audit ring exactly once.
    #[test]
    fn engine_events_feed_reward_and_state_consumers() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let root = temp_root("consumers");
        let cfg = EngineConfig {
            state_dir: Some(root.clone()),
            ..EngineConfig::default()
        };
        let store = StateStore::new(&root);

        let mut bus = EventBus::new();
        // Reward/pet consumer wired as a pure observer (§8.1).
        let ledger = Arc::new(Mutex::new(RewardLedger::default()));
        let ledger_sink = ledger.clone();
        bus.subscribe(move |event: &EngineEvent| {
            ledger_sink.lock().expect("ledger").consume(event, T0);
        });

        let mut orch = Orchestrator::new();
        orch.join = JoinState::joined("mesh-home");
        let arms = parity_arms();
        let hosts = demo_hosts();
        for now in [T0, T0 + 1, T0 + DEFAULT_SCAN_INTERVAL_S] {
            orch.step(
                &catalog,
                &arms,
                &scope(),
                &RetryPolicy::default(),
                &cfg,
                now,
                &hosts,
                &demo_oracle,
                &mut bus,
            )
            .expect("epoch ok");
        }

        // Producer → reward/pet consumer: the ledger's books match.
        let ledger = ledger.lock().expect("ledger");
        assert_eq!(ledger.xp, orch.xp, "pet XP stream must match engine");
        assert_eq!(
            ledger.kill_feed.len(),
            orch.cracked.len(),
            "one kill-feed entry per service crack"
        );
        assert!(
            ledger
                .kill_feed
                .iter()
                .all(|k| k.amount == XP_PER_SERVICE_CRACK),
            "service cracks are the highest XP tier"
        );
        assert_eq!(ledger.cracks as usize, orch.cracked.len());
        drop(ledger);

        // Producer → state consumer: versioned state on disk matches.
        let state = store
            .load_state()
            .expect("state loads")
            .expect("state persisted");
        assert_eq!(state.version, ENGINE_STATE_VERSION);
        let mut expected_arms: Vec<String> = arms.armed.iter().cloned().collect();
        expected_arms.sort();
        assert_eq!(state.arms, expected_arms, "arm snapshot must round-trip");
        assert_eq!(state.xp, orch.xp);
        assert_eq!(state.cracked_count, orch.cracked.len());
        assert_eq!(state.updated_epoch_s, T0 + DEFAULT_SCAN_INTERVAL_S);

        // Producer → audit consumer: every event, once, as redacted JSONL.
        assert_eq!(
            store.audit_len().expect("audit len"),
            bus.events().len(),
            "audit ring must hold every published event"
        );
        let raw = std::fs::read_to_string(store.audit_path()).expect("audit file");
        let audited: Vec<serde_json::Value> = raw
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("valid JSONL"))
            .collect();
        assert_eq!(audited.len(), bus.events().len());
        for (ev, line) in bus.events().iter().zip(&audited) {
            assert_eq!(line["event"], ev.kind(), "audit order must match bus");
        }
        std::fs::remove_dir_all(&root).ok();
    }

    /// Join-seam contract (verification policy §7, parity row 1):
    /// join-driver events → [`JoinLedger`] fold → engine state →
    /// orchestrator gate. While the STA link is down, nothing downstream
    /// runs; once the join events land, the loop unblocks and runs the
    /// full pipeline. The gate state is *only* ever what the fold says —
    /// the producer (supervisor) and consumer (orchestrator) provably
    /// agree through the event log.
    #[test]
    fn join_events_fold_into_engine_state_and_gate_the_loop() {
        use crate::join::{JoinLedger, JoinSupervisor};
        use crate::sim::{DemoJoinView, DEMO_JOIN_SSID};

        let catalog = Catalog::load_generated().expect("generated catalog");
        let mut orch = Orchestrator::new(); // default: not joined (fail closed)
        let mut bus = EventBus::new();
        let join_ledger = Arc::new(Mutex::new(JoinLedger::default()));
        {
            let sink = join_ledger.clone();
            bus.subscribe(move |e: &EngineEvent| sink.lock().expect("fold").consume(e));
        }
        let hosts = demo_hosts();
        let arms = parity_arms();
        let cfg = EngineConfig::default();
        let retry = RetryPolicy::default();

        // Unjoined epoch: the gate blocks — no discovery, no attacks, no
        // XP; the block is published (auditable, never silent).
        orch.step(
            &catalog,
            &arms,
            &scope(),
            &retry,
            &cfg,
            T0,
            &hosts,
            &demo_oracle,
            &mut bus,
        )
        .expect("blocked epoch is ok");
        let kinds: Vec<&str> = bus.events().iter().map(|e| e.kind()).collect();
        assert_eq!(
            kinds.iter().filter(|k| **k == "join_gate_blocked").count(),
            1,
            "the unjoined epoch is blocked exactly once"
        );
        assert!(
            !kinds.contains(&"hosts_discovered"),
            "no discovery without a join"
        );
        assert_eq!(orch.xp, 0, "no reward without a join");
        assert!(orch.identified.is_empty(), "no attacks without a join");

        // The supervisor joins through the injected view; the events fold
        // into the engine state the gate reads.
        let mut joiner = JoinSupervisor::new();
        joiner.provision(DEMO_JOIN_SSID);
        let mut view = DemoJoinView::new();
        joiner.sync(&mut view, &mut bus).expect("join sync");
        orch.join = join_ledger.lock().expect("fold").state().clone();
        assert!(orch.join.is_joined(), "fold agrees with the producer");
        assert_eq!(orch.join.ssid.as_deref(), Some(DEMO_JOIN_SSID));

        // Joined epoch: the gate opens and the full pipeline runs.
        orch.step(
            &catalog,
            &arms,
            &scope(),
            &retry,
            &cfg,
            T0 + 1,
            &hosts,
            &demo_oracle,
            &mut bus,
        )
        .expect("joined epoch ok");
        let kinds: Vec<&str> = bus.events().iter().map(|e| e.kind()).collect();
        assert!(
            kinds.contains(&"hosts_discovered"),
            "discovery runs once joined"
        );
        assert!(!orch.identified.is_empty(), "the identify pass ran");
        assert_eq!(
            kinds.iter().filter(|k| **k == "join_gate_blocked").count(),
            1,
            "the gate never blocks a joined loop"
        );
    }
}
