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
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::attack::{run_bruteforce, ServiceConnector};
use crate::catalog::Catalog;
use crate::dispatch::{
    self, Arms, Decision, DispatchRequest, DispatchState, RetryPolicy, ScopePolicy,
};
use crate::event_bus::{EngineEvent, EventBus};
use crate::join::JoinState;
use crate::loot::{
    execute_exfil, BatteryPolicy, CrackedRecord, ExfilSource, LootStore, PowerState,
};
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
    /// Battery-aware retry policy (§9-M3 exit: "retry-delay respecting
    /// battery"): scales the dispatch retry cooldowns against the
    /// injected power state — AC/unknown never punished, low battery
    /// stretches delays, critical pauses the armed sweep.
    pub battery: BatteryPolicy,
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
            battery: BatteryPolicy::default(),
        }
    }
}

/// Exfil size cap the engine enforces per file (1 MiB; the catalog's
/// `max_bytes` bound is 10 MiB — the engine runs tighter by default).
pub const EXFIL_MAX_BYTES: u64 = 1_048_576;

/// The real-I/O seam bundle the post-join loop runs on (m3 wiring). The
/// loop itself stays pure scheduling + gating: every side effect — the
/// network view, credential cracks, file exfil, taxonomy writes, the
/// power state — arrives through these injected handles. Host tests and
/// demos run the sim fakes; the device binds real ARP discovery output
/// ([`crate::discovery`]), service connectors ([`crate::attack`]) and
/// file fetches ([`crate::loot::ExfilSource`]) behind the same shapes.
pub struct EngineIo<'a> {
    /// The current network view — device: [`crate::discovery::Discovery`]
    /// sweep output bridged via `DiscoveredHost::to_engine_host`; tests
    /// and demos: the sim's scripted hosts.
    pub hosts: &'a [FakeHost],
    /// The service connector that runs gated brute-force attempts,
    /// watchdog-wrapped under the catalog's own `timeout_s` budget
    /// ([`crate::attack::run_bruteforce`]).
    pub connector: &'a Arc<Mutex<dyn ServiceConnector>>,
    /// The injected remote-file source for armed exfil (§8.8 loot
    /// taxonomy: stolen blobs land under `loot/data_stolen/`).
    pub exfil_source: &'a dyn ExfilSource,
    /// The §8.8 loot/taxonomy store: potfile (cracked credentials —
    /// engine books only, never bus events) + stolen manifests.
    pub store: &'a LootStore,
    /// The injected power state gating attacks (battery-aware retry,
    /// §9-M3 exit).
    pub power: PowerState,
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

    /// Resume after restart (§8.8 durability): the dispatch enforcement
    /// bookkeeping — rate windows, daily counts, per-target parent-gating
    /// successes, retry cooldowns — reloads from the data root, so a
    /// reboot never resets the daily transmit budget or short-circuits a
    /// cooldown on a buttonless device. Fail closed: a corrupt record is
    /// an error, never a silent reset. First boot (no file) is a no-op.
    /// The engine's *books* (cracked set, XP, loot) are a separate resume
    /// story (carry-forward: device-daemon resume, §11 ledger).
    pub fn resume_dispatch(&mut self, root: &Path) -> Result<(), String> {
        let store = store_at(root);
        if let Some(state) = store.load_dispatch_state()? {
            self.state = state;
        }
        Ok(())
    }

    /// Run one orchestrator epoch at `now`. All side effects arrive
    /// through the injected [`EngineIo`] seam bundle: the network view
    /// (discovery/ARP output), the service connector (watchdog-wrapped
    /// credential attempts), the exfil source + §8.8 taxonomy store, and
    /// the power state gating attacks. Publishes typed events on `bus`;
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
        io: &EngineIo,
        bus: &mut EventBus,
    ) -> Result<(), String> {
        // Battery-aware retry (§9-M3 exit): the injected power state
        // scales every dispatch cooldown this epoch — low battery
        // stretches them, critical pauses the armed sweep (step 4);
        // AC/unknown pass the base policy through untouched.
        let retry = cfg.battery.effective_retry(retry, &io.power);
        let hosts = io.hosts;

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
                &retry,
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
                &retry,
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
                    &retry,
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

        // 4. Armed brute-force sweep + exfil children on crack — gated on
        //    the battery policy (§9-M3 exit: "retry-delay respecting
        //    battery"). Critical battery pauses attacks entirely while
        //    discovery/identify/vuln still run; the pause is auditable,
        //    never silent (join-gate precedent).
        if !cfg.battery.attacks_allowed(&io.power) {
            bus.publish(EngineEvent::AttackSweepPaused {
                reason: match io.power {
                    PowerState::Battery { pct } => format!("battery critical ({pct}%)"),
                    _ => "battery policy paused attacks".to_string(),
                },
            });
            return self.persist(cfg, bus, now, arms);
        }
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
                // The gated request shape is exactly what the runner
                // spends: one param map — gate check + watchdog-wrapped
                // attempt — so gate and execution cannot drift.
                let mut params: HashMap<String, serde_json::Value> = HashMap::new();
                params.insert("host".into(), serde_json::Value::String(h.ip.clone()));
                params.insert("port".into(), serde_json::Value::from(port as u64));
                params.insert("wordlist".into(), serde_json::Value::String("small".into()));
                let allowed = self.gate(
                    catalog,
                    arms,
                    scope,
                    &retry,
                    cfg,
                    now,
                    Some(&h.open_ports),
                    action,
                    serde_json::to_value(&params).expect("params are valid JSON"),
                    bus,
                );
                if !allowed {
                    continue;
                }
                // Execution seam: the watchdog-wrapped connector attempt
                // ([`crate::attack`]). A miss is a miss; a malfunction or
                // watchdog timeout is a failure — never a guessed crack
                // (fail closed), and auditable (never silent).
                match run_bruteforce(catalog, io.connector, action, &params, None) {
                    Ok(outcome) if outcome.cracked => {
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
                        // Secrets hygiene (§8.6): the credential rides the
                        // engine books + the §8.8 potfile only — never the
                        // event spine (events carry host+service).
                        if let Some((user, password)) = &outcome.credential {
                            io.store
                                .record_cracked(&CrackedRecord {
                                    host: h.ip.clone(),
                                    service: service.to_string(),
                                    user: user.clone(),
                                    password: password.clone(),
                                })
                                .map_err(|e| format!("potfile: {e}"))?;
                        }
                        // Exfil child: parent gate satisfied per-target above.
                        let path = format!("/loot/data_stolen/{service}@{}", h.ip);
                        if self.gate(
                            catalog,
                            arms,
                            scope,
                            &retry,
                            cfg,
                            now,
                            None,
                            "attack.exfil_file",
                            serde_json::json!({
                                "host": h.ip,
                                "path": path,
                                "max_bytes": EXFIL_MAX_BYTES
                            }),
                            bus,
                        ) {
                            // Execution seam: the injected source fetches,
                            // the cap enforces fail-closed, the taxonomy
                            // stores the blob + typed record. A malfunction
                            // is bookkept as a failure — never an invented
                            // loot record.
                            match execute_exfil(
                                io.exfil_source,
                                io.store,
                                &h.ip,
                                service,
                                &path,
                                EXFIL_MAX_BYTES,
                            ) {
                                Ok(out) => {
                                    self.loot.push((out.path.clone(), out.bytes));
                                    bus.publish(EngineEvent::LootRecorded {
                                        path: out.path,
                                        bytes: out.bytes,
                                    });
                                }
                                Err(e) => {
                                    self.state.note_failure("attack.exfil_file", &h.ip, now);
                                    bus.publish(EngineEvent::DispatchDenied {
                                        action: "attack.exfil_file".to_string(),
                                        reason: format!("exfil failed: {e}"),
                                    });
                                }
                            }
                        }
                    }
                    Ok(_) => {
                        self.state.note_failure(action, &h.ip, now);
                    }
                    Err(e) => {
                        self.state.note_failure(action, &h.ip, now);
                        bus.publish(EngineEvent::DispatchDenied {
                            action: action.to_string(),
                            reason: format!("attempt failed: {e}"),
                        });
                    }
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
            // §8.8 durability of the enforcement bookkeeping: rate
            // windows, daily counts, parent-gating successes and retry
            // cooldowns survive the epoch — and the reboot (m5 audit).
            store.save_dispatch_state(&self.state)?;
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
        // The real-I/O seam bundle the loop runs on (m3 wiring): sim
        // fakes stand in for the device's ARP/service/file bindings.
        let connector: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(crate::sim::DemoConnector));
        let exfil_source = crate::sim::DemoExfilSource;
        let root = temp_root("epochs");
        let store = LootStore::new(&root);
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &store,
            power: PowerState::OnAc,
        };
        // Epoch 1: full sweep. Epoch 2: idle tick (intervals not due).
        // Epoch 3: rescan due.
        for now in [T0, T0 + 1, T0 + DEFAULT_SCAN_INTERVAL_S] {
            orch.step(catalog, &arms, &scope(), &retry, cfg, now, &io, &mut bus)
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
        let hosts = demo_hosts();
        let connector: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(crate::sim::DemoConnector));
        let exfil_source = crate::sim::DemoExfilSource;
        let root = temp_root("blacklist");
        let store = LootStore::new(&root);
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &store,
            power: PowerState::OnAc,
        };
        orch.step(
            &catalog,
            &parity_arms(),
            &scope(),
            &RetryPolicy::default(),
            &EngineConfig::default(),
            T0,
            &io,
            &mut bus,
        )
        .expect("epoch ok");
        std::fs::remove_dir_all(&root).ok();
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
        let hosts = demo_hosts();
        let connector: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(crate::sim::DemoConnector));
        let exfil_source = crate::sim::DemoExfilSource;
        let tax_root = temp_root("taxonomy");
        let store = LootStore::new(&tax_root);
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &store,
            power: PowerState::OnAc,
        };
        orch.step(
            &catalog,
            &parity_arms(),
            &scope(),
            &RetryPolicy::default(),
            &cfg,
            T0,
            &io,
            &mut bus,
        )
        .expect("epoch ok");
        std::fs::remove_dir_all(&tax_root).ok();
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
        let connector: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(crate::sim::DemoConnector));
        let exfil_source = crate::sim::DemoExfilSource;
        let tax_root = temp_root("consumers-tax");
        let tax_store = LootStore::new(&tax_root);
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &tax_store,
            power: PowerState::OnAc,
        };
        for now in [T0, T0 + 1, T0 + DEFAULT_SCAN_INTERVAL_S] {
            orch.step(
                &catalog,
                &arms,
                &scope(),
                &RetryPolicy::default(),
                &cfg,
                now,
                &io,
                &mut bus,
            )
            .expect("epoch ok");
        }
        std::fs::remove_dir_all(&tax_root).ok();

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

    /// Engine-event → pet-consumer contract (verification policy §7,
    /// §8.7/§9-M4): engine events flow through the bus into the pet —
    /// its economy mirrors the engine's own XP books (crack-tier coins,
    /// reward recency on the loop's clock), the mood ladder commits on
    /// the injected clock, the committed transition is published as
    /// [`EngineEvent::MoodChanged`] (auditable, never silent), and the
    /// hysteresis bookkeeping survives the §8.8 pet-state store — a
    /// reboot never loses mid-window mood history.
    #[test]
    fn engine_events_feed_pet_consumer() {
        use crate::pet::{Mood, PetPersona};

        let catalog = Catalog::load_generated().expect("generated catalog");
        let mut orch = Orchestrator::new();
        orch.join = JoinState::joined("mesh-home");
        let mut bus = EventBus::new();
        let mut pet = PetPersona::default();

        let hosts = demo_hosts();
        let arms = parity_arms();
        let cfg = EngineConfig::default();
        let retry = RetryPolicy::default();
        let connector: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(crate::sim::DemoConnector));
        let exfil_source = crate::sim::DemoExfilSource;
        let tax_root = temp_root("pet-tax");
        let tax_store = LootStore::new(&tax_root);
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &tax_store,
            power: PowerState::OnAc,
        };

        // Duty-loop wiring: after each epoch, feed the newly published
        // events into the pet on that epoch's clock (events carry no
        // timestamps — producers publish, consumers observe on the
        // loop's injected clock).
        let mut cursor = 0;
        for now in [T0, T0 + 1, T0 + DEFAULT_SCAN_INTERVAL_S] {
            orch.step(&catalog, &arms, &scope(), &retry, &cfg, now, &io, &mut bus)
                .expect("epoch ok");
            for e in bus.events_since(cursor) {
                pet.observe(e, now);
            }
            cursor = bus.events().len();
        }
        std::fs::remove_dir_all(&tax_root).ok();

        // Producer → pet economy: 3 service cracks → crack-tier coins,
        // and the reward recency is the epoch of the last *rewarding*
        // event — the first sweep epoch, where all three cracks land
        // (the rescan epoch is skip-cracked: no new rewards, so the
        // recency honestly does not move; the engine's own books —
        // xp/kill-feed — are the reward ledger's contract).
        assert_eq!(
            pet.state.coins,
            3 * (XP_PER_SERVICE_CRACK / pet.policy.coins_per_xp) as i64,
            "coins mirror the XP ladder, tier-proportional"
        );
        assert_eq!(pet.state.last_rewarding_epoch_s, Some(T0));

        // Mood ladder on the injected clock: recent rewarding activity
        // thrills the pet — committed only after the hysteresis window,
        // never early, never silent.
        let t_end = T0 + DEFAULT_SCAN_INTERVAL_S;
        assert!(
            pet.tick(t_end, &PowerState::OnAc).is_none(),
            "pending, not committed"
        );
        let transition = pet
            .tick(t_end + pet.policy.hysteresis_s + 1, &PowerState::OnAc)
            .expect("commits after the window");
        assert_eq!(
            (transition.from, transition.to),
            (Mood::Content, Mood::Excited)
        );

        // The committed transition is a spine event (the duty loop
        // publishes it): tagged JSONL `mood_changed` with both moods.
        let mood_ev = EngineEvent::MoodChanged {
            from: transition.from,
            to: transition.to,
            reason: transition.reason,
        };
        assert_eq!(mood_ev.kind(), "mood_changed");
        let line: serde_json::Value =
            serde_json::from_str(&mood_ev.to_jsonl()).expect("valid JSONL");
        assert_eq!(line["event"], "mood_changed");
        assert_eq!(line["from"], "content");
        assert_eq!(line["to"], "excited");

        // Producer → pet-state store: mid-hysteresis bookkeeping is
        // durable (§8.8) — a restart resumes the same mood history.
        let root = temp_root("pet-store");
        let store = StateStore::new(&root);
        store.save_pet_state(&pet.state).expect("save pet state");
        let back = store
            .load_pet_state()
            .expect("load")
            .expect("pet state persisted");
        assert_eq!(back, pet.state);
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
        let connector: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(crate::sim::DemoConnector));
        let exfil_source = crate::sim::DemoExfilSource;
        let tax_root = temp_root("join-tax");
        let tax_store = LootStore::new(&tax_root);
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &tax_store,
            power: PowerState::OnAc,
        };

        // Unjoined epoch: the gate blocks — no discovery, no attacks, no
        // XP; the block is published (auditable, never silent).
        orch.step(&catalog, &arms, &scope(), &retry, &cfg, T0, &io, &mut bus)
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
            &io,
            &mut bus,
        )
        .expect("joined epoch ok");
        std::fs::remove_dir_all(&tax_root).ok();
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

    /// §7/§8.4/§8.8 wiring contract (this task's seam): the loop runs on
    /// the real-I/O seam bundle — hosts in, connector cracks + injected
    /// exfil source through the watchdog/cap paths — and the §8.8
    /// taxonomy on disk agrees with the engine's books exactly (potfile
    /// lines = cracks with credentials, stolen manifest + blobs = loot
    /// records), while the event spine stays credential-free (§8.6) and
    /// the run report round-trips typed.
    #[test]
    fn io_seams_feed_cracks_exfil_and_the_loot_taxonomy() {
        use crate::loot::{CrackedRecord, ReportDoc, StolenRecord};

        let catalog = Catalog::load_generated().expect("generated catalog");
        let root = temp_root("io-taxonomy");
        let store = LootStore::new(&root);
        let hosts = demo_hosts();
        let connector: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(crate::sim::DemoConnector));
        let exfil_source = crate::sim::DemoExfilSource;
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &store,
            power: PowerState::OnAc,
        };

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
            &io,
            &mut bus,
        )
        .expect("epoch ok");

        // Connector-driven cracks: exactly the demo oracle's answers.
        assert_eq!(orch.cracked.len(), 3, "connector cracks land");
        assert!(orch
            .cracked
            .contains(&("10.0.0.52".to_string(), "ssh".into())));
        assert!(orch
            .cracked
            .contains(&("10.0.0.31".to_string(), "ftp".into())));
        assert!(orch
            .cracked
            .contains(&("10.0.0.31".to_string(), "smb".into())));

        // Producer → potfile consumer: one credential record per crack,
        // hosts matching the engine's books (secrets in the books only).
        let pot_raw =
            std::fs::read_to_string(root.join("potfile/crackedpwd.jsonl")).expect("potfile");
        let pot: Vec<CrackedRecord> = pot_raw
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("typed"))
            .collect();
        assert_eq!(pot.len(), orch.cracked.len(), "potfile mirrors the books");
        let mut pot_hosts: Vec<&str> = pot.iter().map(|r| r.host.as_str()).collect();
        pot_hosts.sort();
        let mut book_hosts: Vec<&str> = orch.cracked.iter().map(|(h, _)| h.as_str()).collect();
        book_hosts.sort();
        assert_eq!(pot_hosts, book_hosts);
        assert!(pot
            .iter()
            .all(|r| !r.user.is_empty() && !r.password.is_empty()));

        // Producer → stolen taxonomy: manifest lines + blobs on disk,
        // bytes exactly what the injected source produced.
        let stolen_raw = std::fs::read_to_string(root.join("loot/data_stolen/stolen.jsonl"))
            .expect("stolen manifest");
        let stolen: Vec<StolenRecord> = stolen_raw
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("typed"))
            .collect();
        assert_eq!(stolen.len(), orch.loot.len(), "stolen mirrors the books");
        assert!(stolen.iter().all(|r| r.bytes == 64), "demo source size");
        let blobs = std::fs::read_dir(root.join("loot/data_stolen"))
            .expect("data_stolen")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "bin"))
            .count();
        assert_eq!(blobs, orch.loot.len(), "every record has its blob");
        assert_eq!(
            bus.events()
                .iter()
                .filter(|e| matches!(e, EngineEvent::LootRecorded { .. }))
                .count(),
            orch.loot.len(),
            "one loot event per exfil"
        );

        // §8.6 secrets hygiene: crack events carry host+service only —
        // no credential field anywhere on the event spine.
        for ev in bus.events() {
            if matches!(ev, EngineEvent::ServiceCracked { .. }) {
                let v: serde_json::Value = serde_json::from_str(&ev.to_jsonl()).expect("json");
                let obj = v.as_object().expect("object");
                assert!(
                    obj.keys()
                        .all(|k| ["event", "host", "service"].contains(&k.as_str())),
                    "crack event leaks beyond host+service: {obj:?}"
                );
            }
        }

        // The run report (§9-M3 artifact) round-trips from the books.
        let doc = ReportDoc {
            generated_epoch_s: T0,
            hosts_discovered: hosts.len(),
            cracked: orch.cracked.clone(),
            loot: orch.loot.clone(),
            findings: orch.findings.clone(),
            xp: orch.xp,
        };
        let report = store.write_report(&doc).expect("report written");
        let latest: ReportDoc = serde_json::from_str(
            &std::fs::read_to_string(root.join("loot/reports/latest.json")).expect("latest"),
        )
        .expect("typed report");
        assert_eq!(latest, doc);
        assert_eq!(
            std::fs::read_to_string(&report).expect("dated"),
            std::fs::read_to_string(root.join("loot/reports/latest.json")).expect("latest")
        );
        std::fs::remove_dir_all(&root).ok();
    }

    /// Battery-aware retry seam (§9-M3 exit: "retry-delay respecting
    /// battery"): critical battery pauses the armed sweep — audibly
    /// (`AttackSweepPaused`, never silent) — while discovery/identify
    /// still run and no credential is spent; low battery keeps attacks
    /// flowing (the delay stretch itself is pure policy, pinned in
    /// `loot.rs`); AC never pauses.
    #[test]
    fn battery_gates_the_attack_sweep() {
        let catalog = Catalog::load_generated().expect("generated catalog");

        // Critical battery: the sweep pauses, the pause is auditable,
        // discovery/identify still run, nothing is cracked or stored.
        let root = temp_root("battery-crit");
        let store = LootStore::new(&root);
        let hosts = demo_hosts();
        let connector: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(crate::sim::DemoConnector));
        let exfil_source = crate::sim::DemoExfilSource;
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &store,
            power: PowerState::Battery { pct: 4 },
        };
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
            &io,
            &mut bus,
        )
        .expect("paused epoch ok");
        let pauses: Vec<_> = bus
            .events()
            .iter()
            .filter(|e| matches!(e, EngineEvent::AttackSweepPaused { .. }))
            .collect();
        assert_eq!(pauses.len(), 1, "the pause is published exactly once");
        assert!(orch.cracked.is_empty(), "critical battery cracks nothing");
        assert!(orch.loot.is_empty());
        assert!(
            !root.join("potfile/crackedpwd.jsonl").exists(),
            "no credential reaches the potfile"
        );
        let kinds: Vec<&str> = bus.events().iter().map(|e| e.kind()).collect();
        assert!(
            kinds.contains(&"hosts_discovered"),
            "discovery still runs on battery"
        );
        assert!(!orch.identified.is_empty(), "identify still runs");
        std::fs::remove_dir_all(&root).ok();

        // Low battery: attacks keep flowing (the stretch applies to
        // retry cooldowns, not to first attempts).
        let root = temp_root("battery-low");
        let store = LootStore::new(&root);
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &store,
            power: PowerState::Battery { pct: 10 },
        };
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
            &io,
            &mut bus,
        )
        .expect("low-battery epoch ok");
        assert!(
            !bus.events()
                .iter()
                .any(|e| matches!(e, EngineEvent::AttackSweepPaused { .. })),
            "low battery does not pause"
        );
        assert_eq!(orch.cracked.len(), 3, "low battery still cracks");
        std::fs::remove_dir_all(&root).ok();
    }

    /// §7 seam contract (m5 enforcement audit): the dispatch enforcement
    /// bookkeeping survives the reboot — a resumed engine's daily budget
    /// is still spent, so the rescan epoch is denied exactly as the
    /// pre-reboot engine denies it, while a fresh (non-resumed) engine
    /// would dispatch. A buttonless device can no longer outlive its
    /// daily transmit budget by rebooting.
    #[test]
    fn daily_budget_enforcement_survives_restart() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let root = temp_root("dispatch-budget-restart");
        let cfg = EngineConfig {
            state_dir: Some(root.clone()),
            daily_budget: 1, // every action gets exactly one dispatch per day
            rate_limit_per_min: 100,
            ..EngineConfig::default()
        };
        let hosts = demo_hosts();
        let connector: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(crate::sim::DemoConnector));
        let exfil_source = crate::sim::DemoExfilSource;
        let store = LootStore::new(&root);
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &store,
            power: PowerState::OnAc,
        };
        let arms = parity_arms();
        let retry = RetryPolicy::default();
        let denied_by_budget = |events: &[EngineEvent]| {
            events.iter().any(|e| {
                matches!(
                    e,
                    EngineEvent::DispatchDenied { action, reason }
                        if action == "network.discover_hosts" && reason.contains("daily budget")
                )
            })
        };

        // Engine A: epoch 1 spends the discovery budget; the rescan
        // epoch is denied by the spent counter.
        let mut a = Orchestrator::new();
        a.join = JoinState::joined("mesh-home");
        let mut bus_a = EventBus::new();
        a.step(&catalog, &arms, &scope(), &retry, &cfg, T0, &io, &mut bus_a)
            .expect("epoch 1");
        a.step(
            &catalog,
            &arms,
            &scope(),
            &retry,
            &cfg,
            T0 + DEFAULT_SCAN_INTERVAL_S + 1,
            &io,
            &mut bus_a,
        )
        .expect("epoch 2");
        assert!(
            denied_by_budget(bus_a.events()),
            "epoch 2 rescan denied by the spent daily budget"
        );

        // Engine B: fresh in-memory state, resumed from the §8.8 root —
        // the budget is still spent (a reboot never resets it).
        let mut b = Orchestrator::new();
        b.join = JoinState::joined("mesh-home");
        b.resume_dispatch(&root).expect("resume");
        let mut bus_b = EventBus::new();
        b.step(
            &catalog,
            &arms,
            &scope(),
            &retry,
            &cfg,
            T0 + 2 * DEFAULT_SCAN_INTERVAL_S + 2,
            &io,
            &mut bus_b,
        )
        .expect("epoch B");
        assert!(
            denied_by_budget(bus_b.events()),
            "resumed engine still denied — the durable book enforces"
        );

        // Control: a fresh engine with no resume dispatches the scan —
        // the denials above are the restored bookkeeping, not the clock.
        let mut c = Orchestrator::new();
        c.join = JoinState::joined("mesh-home");
        let mut bus_c = EventBus::new();
        c.step(&catalog, &arms, &scope(), &retry, &cfg, T0, &io, &mut bus_c)
            .expect("epoch C");
        assert!(
            !denied_by_budget(bus_c.events()),
            "fresh engine dispatches (the denial is the restored budget)"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    /// §7 seam contract (m5 enforcement audit): the outcome-aware retry
    /// cooldown survives the reboot too — a recorded failure holds its
    /// (action, target) pair past the restart, and the held denial is
    /// audible (DispatchDenied), never silent.
    #[test]
    fn failed_cooldown_survives_restart() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let root = temp_root("cooldown-restart");
        let cfg = EngineConfig {
            state_dir: Some(root.clone()),
            ..EngineConfig::default()
        };
        let hosts = demo_hosts();
        let connector: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(crate::sim::DemoConnector));
        let exfil_source = crate::sim::DemoExfilSource;
        let store = LootStore::new(&root);
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &store,
            power: PowerState::OnAc,
        };
        let arms = parity_arms();
        let retry = RetryPolicy::default(); // 600 s failed cooldown
        let ssh_in_cooldown = |events: &[EngineEvent]| {
            events.iter().any(|e| {
                matches!(
                    e,
                    EngineEvent::DispatchDenied { action, reason }
                        if action == "attack.bruteforce_ssh" && reason.contains("cooldown")
                )
            })
        };

        // Engine A: a failure recorded on the ssh target just before the
        // epoch holds the sweep's ssh attempt in cooldown.
        let mut a = Orchestrator::new();
        a.join = JoinState::joined("mesh-home");
        a.state
            .note_failure("attack.bruteforce_ssh", "10.0.0.52", T0);
        let mut bus_a = EventBus::new();
        a.step(&catalog, &arms, &scope(), &retry, &cfg, T0, &io, &mut bus_a)
            .expect("epoch");
        assert!(ssh_in_cooldown(bus_a.events()), "cooldown holds in-process");

        // Engine B: resumed 60 s later — the cooldown still holds
        // (the 600 s policy outlives the reboot).
        let mut b = Orchestrator::new();
        b.join = JoinState::joined("mesh-home");
        b.resume_dispatch(&root).expect("resume");
        let mut bus_b = EventBus::new();
        b.step(
            &catalog,
            &arms,
            &scope(),
            &retry,
            &cfg,
            T0 + 60,
            &io,
            &mut bus_b,
        )
        .expect("epoch B");
        assert!(
            ssh_in_cooldown(bus_b.events()),
            "resumed engine still holds the cooldown"
        );
        std::fs::remove_dir_all(&root).ok();
    }
}
