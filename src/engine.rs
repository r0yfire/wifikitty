//! Post-join orchestrator engine — the "Bjorn layer" (PROJECT_PLAN §8.4).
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
use crate::rewards::XP_PER_SERVICE_CRACK;
use crate::sim::{FakeHost, SimEvent};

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
}

#[allow(clippy::too_many_arguments)]
impl Orchestrator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Run one orchestrator epoch at `now`. `hosts` is the current network
    /// view (what discovery/ARP would report); `oracle` decides whether a
    /// credential attempt succeeds. Appends to `events`; persists loot /
    /// findings JSONL when [`EngineConfig::loot_dir`] is set.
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
        events: &mut Vec<SimEvent>,
    ) -> Result<(), String> {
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
                events,
            );
            if !ok {
                return self.persist(cfg);
            }
            self.last_scan = Some(now);
            events.push(SimEvent::HostsDiscovered { hosts: hosts.len() });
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
                events,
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
                    events,
                )
            {
                self.last_vuln.insert(h.ip.clone(), now);
                self.findings.push((h.ip.clone(), h.vulns));
                events.push(SimEvent::VulnFindings {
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
                    events,
                );
                if !allowed {
                    continue;
                }
                if oracle(&h.ip, service) {
                    self.state.note_success(action, &h.ip, now);
                    self.cracked_set.insert((h.ip.clone(), service.to_string()));
                    self.cracked.push((h.ip.clone(), service.to_string()));
                    self.xp += XP_PER_SERVICE_CRACK;
                    events.push(SimEvent::ServiceCracked {
                        host: h.ip.clone(),
                        service,
                    });
                    events.push(SimEvent::PetXp {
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
                        events,
                    ) {
                        let bytes = 64u64;
                        self.loot.push((path.clone(), bytes));
                        events.push(SimEvent::LootRecorded { path, bytes });
                    }
                } else {
                    self.state.note_failure(action, &h.ip, now);
                }
            }
        }

        self.persist(cfg)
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
        events: &mut Vec<SimEvent>,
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
                events.push(SimEvent::DispatchDenied {
                    action: action.to_string(),
                    reason,
                });
                false
            }
        }
    }

    /// JSONL persistence for the loot taxonomy (§8.8). Deterministic
    /// overwrite per run; real deployments append under engine management.
    fn persist(&self, cfg: &EngineConfig) -> Result<(), String> {
        let Some(dir) = &cfg.loot_dir else {
            return Ok(());
        };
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
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;
    use crate::sim::{demo_hosts, parity_arms, DEMO_NOW_EPOCH_S};

    const T0: u64 = DEMO_NOW_EPOCH_S;

    fn scope() -> ScopePolicy {
        ScopePolicy {
            deny_hosts: vec!["10.0.0.9".into()],
            ..ScopePolicy::default()
        }
    }

    fn run_three_epochs(catalog: &Catalog, cfg: &EngineConfig) -> (Orchestrator, Vec<SimEvent>) {
        let mut orch = Orchestrator::new();
        let mut events = Vec::new();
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
                &mut events,
            )
            .expect("epoch ok");
        }
        (orch, events)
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
            .filter(|e| matches!(e, SimEvent::HostsDiscovered { .. }))
            .count();
        assert_eq!(scans, 2, "rescan only when the interval is due");
        // Idle epoch exercised the retry cooldown on the failed telnet.
        assert!(events.iter().any(|e| matches!(
            e,
            SimEvent::DispatchDenied { action, reason }
                if action == "attack.bruteforce_telnet" && reason.contains("cooldown")
        )));
    }

    #[test]
    fn engine_never_touches_blacklisted_hosts() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let mut orch = Orchestrator::new();
        let mut events = Vec::new();
        orch.step(
            &catalog,
            &parity_arms(),
            &scope(),
            &RetryPolicy::default(),
            &EngineConfig::default(),
            T0,
            &demo_hosts(),
            &demo_oracle,
            &mut events,
        )
        .expect("epoch ok");
        assert!(!orch.identified.contains("10.0.0.9"));
        assert!(!orch.cracked.iter().any(|(h, _)| h == "10.0.0.9"));
        // The blacklist denial itself is observable.
        assert!(events.iter().any(|e| matches!(
            e,
            SimEvent::DispatchDenied { reason, .. } if reason.contains("blacklisted")
        )));
    }

    #[test]
    fn engine_persists_loot_and_findings_jsonl() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let dir =
            std::env::temp_dir().join(format!("wifikitty-engine-test-{}", std::process::id()));
        let cfg = EngineConfig {
            loot_dir: Some(dir.clone()),
            ..EngineConfig::default()
        };
        let mut orch = Orchestrator::new();
        let mut events = Vec::new();
        orch.step(
            &catalog,
            &parity_arms(),
            &scope(),
            &RetryPolicy::default(),
            &cfg,
            T0,
            &demo_hosts(),
            &demo_oracle,
            &mut events,
        )
        .expect("epoch ok");
        let loot = std::fs::read_to_string(dir.join("loot.jsonl")).expect("loot.jsonl");
        let lines: Vec<serde_json::Value> = loot
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("valid JSONL"))
            .collect();
        assert_eq!(lines.len(), orch.loot.len());
        assert!(lines.iter().all(|v| v["kind"] == "stolen"));
        let findings = std::fs::read_to_string(dir.join("findings.jsonl")).expect("findings.jsonl");
        assert!(!findings.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }
}
