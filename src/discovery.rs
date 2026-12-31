//! Discovery connector seam (PROJECT_PLAN §8.4; loki ARP-table pattern,
//! firewall-proof): the host-side connectors that turn a joined network
//! into the verified target inventory the attack pipeline works from —
//! ARP-table sweep, port scan, service identify — and the known-IP set
//! that makes new-host detection an event (Ragnar pattern: new hosts
//! trigger event-driven re-attack).
//!
//! The seam mirrors [`crate::radio::RadioDriver`] / [`crate::join::
//! JoinDriver`]'s discipline: the network view is **injected** (host tests
//! run a scripted fake; the device binds the real ARP/scan/probe
//! implementation behind the same trait), all I/O is fail-closed (a
//! driver malfunction or malformed input is an error, never a guessed
//! inventory), and discovery output publishes on the typed event spine.
//!
//! The identify pass is the source of the attack pipeline's gating
//! inputs: [`DiscoveredHost::open_ports`] is *verified* scan output, which
//! is exactly what the dispatch port-condition gate consumes
//! (verification policy §7: identify/services → attack gating inputs).

use std::collections::HashSet;
use std::fmt;

use crate::event_bus::{EngineEvent, EventBus};

/// Discovery malfunction class — fail closed, never a guessed answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryError {
    /// The network view is not ready (driver error).
    Unavailable(String),
    /// An operation exceeded its watchdog budget (device binding).
    Timeout,
    /// Input the connector refuses to guess at (bad CIDR, bad address).
    MalformedInput(String),
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiscoveryError::Unavailable(r) => write!(f, "network view unavailable: {r}"),
            DiscoveryError::Timeout => write!(f, "discovery operation timed out"),
            DiscoveryError::MalformedInput(r) => write!(f, "malformed input: {r}"),
        }
    }
}

impl std::error::Error for DiscoveryError {}

/// One verified host in the target inventory. `open_ports` is *verified*
/// scan output (the dispatch port-condition gate's input); `services` are
/// probe-identified names (None-probes never invent services).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DiscoveredHost {
    pub ip: String,
    pub mac: Option<String>,
    pub open_ports: Vec<u16>,
    pub services: Vec<String>,
}

/// Bridge to the orchestrator's host view ([`crate::sim::FakeHost`]):
/// discovery output feeds the post-join loop without reshaping.
impl DiscoveredHost {
    pub fn to_engine_host(&self, vulns: u32) -> crate::sim::FakeHost {
        crate::sim::FakeHost {
            ip: self.ip.clone(),
            open_ports: self.open_ports.clone(),
            vulns,
        }
    }
}

/// The injected discovery network view — ARP table, port scan, service
/// probe. Every method is fail-closed: `Err` is a malfunction (end the
/// pass), `Ok` is the network's honest answer.
pub trait DiscoveryDriver {
    /// ARP-table entries `(ip, mac)` — the firewall-proof source of truth
    /// (loki pattern): hosts answer ARP even when they drop ICMP.
    fn arp_table(&mut self) -> Result<Vec<(String, String)>, DiscoveryError>;
    /// Verified open ports on a host (scan output; empty = nothing open).
    fn port_scan(&mut self, host: &str) -> Result<Vec<u16>, DiscoveryError>;
    /// Service identification on a probed port: `None` = unknown or
    /// closed — never a guessed service name.
    fn probe(&mut self, host: &str, port: u16) -> Result<Option<String>, DiscoveryError>;
}

/// IPv4 dotted-quad parse, fail-closed.
fn parse_ipv4(s: &str) -> Result<u32, DiscoveryError> {
    let mut octets = s.split('.');
    let mut v = 0u32;
    for _ in 0..4 {
        let o: u32 = octets
            .next()
            .and_then(|x| x.parse().ok())
            .ok_or_else(|| DiscoveryError::MalformedInput(format!("bad IPv4 `{s}`")))?;
        if o > 255 {
            return Err(DiscoveryError::MalformedInput(format!(
                "IPv4 octet out of range in `{s}`"
            )));
        }
        v = (v << 8) | o;
    }
    if octets.next().is_some() {
        return Err(DiscoveryError::MalformedInput(format!("bad IPv4 `{s}`")));
    }
    Ok(v)
}

/// CIDR membership, fail-closed on anything malformed (a bad CIDR denies
/// the whole sweep — no silent partial scope).
fn in_cidr(ip: &str, cidr: &str) -> Result<bool, DiscoveryError> {
    let (net, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| DiscoveryError::MalformedInput(format!("cidr `{cidr}` missing /prefix")))?;
    let prefix: u32 = prefix.parse().map_err(|_| {
        DiscoveryError::MalformedInput(format!("cidr prefix `{prefix}` not a number"))
    })?;
    if prefix > 32 {
        return Err(DiscoveryError::MalformedInput(format!(
            "cidr prefix {prefix} > 32"
        )));
    }
    let ip_u32 = parse_ipv4(ip)?;
    let net_u32 = parse_ipv4(net)?;
    if prefix == 0 {
        return Ok(true);
    }
    let mask = !0u32 << (32 - prefix);
    Ok(ip_u32 & mask == net_u32 & mask)
}

/// The discovery service: ARP-first sweep + identify pass + the known-IP
/// set that makes new-host detection an event (§8.4, Ragnar pattern).
/// Pure connector: it produces inventory and events; the orchestrator
/// decides what to do with them.
#[derive(Debug, Default)]
pub struct Discovery {
    /// Known-IP set: hosts seen in a previous sweep. New members publish
    /// [`EngineEvent::NewHostDetected`] — the event-driven re-attack
    /// trigger.
    known_ips: HashSet<String>,
}

impl Discovery {
    pub fn new() -> Self {
        Self::default()
    }

    /// ARP-table sweep: in-scope entries, capped at `max_hosts`
    /// (battery/resource ceiling), deduplicated. First sighting of an IP
    /// publishes `NewHostDetected`; the known set grows after the sweep.
    /// Fail-closed: a driver error or malformed CIDR ends the sweep with
    /// `Err` — nothing downstream runs on a partial inventory.
    pub fn sweep(
        &mut self,
        driver: &mut dyn DiscoveryDriver,
        cidr: &str,
        max_hosts: usize,
        bus: &mut EventBus,
    ) -> Result<Vec<DiscoveredHost>, DiscoveryError> {
        // Validate the CIDR before spending any I/O (fail closed early).
        let _ = in_cidr("0.0.0.0", cidr)?;
        let table = driver.arp_table()?;
        let mut hosts = Vec::new();
        let mut seen = HashSet::new();
        for (ip, mac) in table {
            if hosts.len() >= max_hosts {
                break;
            }
            if !in_cidr(&ip, cidr)? || !seen.insert(ip.clone()) {
                continue;
            }
            if !self.known_ips.contains(&ip) {
                bus.publish(EngineEvent::NewHostDetected { ip: ip.clone() });
            }
            self.known_ips.insert(ip.clone());
            hosts.push(DiscoveredHost {
                ip,
                mac: Some(mac),
                ..Default::default()
            });
        }
        Ok(hosts)
    }

    /// Identify pass for one host: port scan + service probe → the
    /// verified inventory row the attack gating consumes. Fail-closed: a
    /// driver error ends the pass (no guessed ports, no guessed services).
    pub fn identify(
        &mut self,
        driver: &mut dyn DiscoveryDriver,
        host: &str,
        max_ports: usize,
    ) -> Result<DiscoveredHost, DiscoveryError> {
        let ports = driver.port_scan(host)?;
        let ports: Vec<u16> = ports.into_iter().take(max_ports).collect();
        let mut services = Vec::new();
        for p in &ports {
            if let Some(s) = driver.probe(host, *p)? {
                services.push(s);
            }
        }
        services.sort();
        Ok(DiscoveredHost {
            ip: host.to_string(),
            mac: None,
            open_ports: ports,
            services,
        })
    }

    /// True once an IP has been seen in a sweep (known-IP set probe).
    pub fn is_known(&self, ip: &str) -> bool {
        self.known_ips.contains(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;
    use crate::dispatch::{DispatchState, RetryPolicy, ScopePolicy};
    use crate::sim::{demo_hosts, parity_arms, DEMO_NOW_EPOCH_S};

    const T0: u64 = DEMO_NOW_EPOCH_S;

    /// Scripted discovery view over the demo network: the ARP table and
    /// port scans match [`demo_hosts`] (the same scripted network the
    /// attack pipeline hunts), so connector output and pipeline input are
    /// one coherent surface.
    struct FakeDiscoveryView {
        table: Vec<(String, String)>,
        broken: bool,
    }

    impl FakeDiscoveryView {
        fn new() -> Self {
            FakeDiscoveryView {
                table: vec![
                    ("10.0.0.20".into(), "02:cc:00:00:00:20".into()),
                    ("10.0.0.31".into(), "02:cc:00:00:00:31".into()),
                    ("10.0.0.52".into(), "02:cc:00:00:00:52".into()),
                    ("10.0.0.9".into(), "02:cc:00:00:00:09".into()),
                    // Out-of-scope noise: a different subnet.
                    ("192.168.1.5".into(), "02:cc:00:00:01:05".into()),
                ],
                broken: false,
            }
        }
    }

    impl DiscoveryDriver for FakeDiscoveryView {
        fn arp_table(&mut self) -> Result<Vec<(String, String)>, DiscoveryError> {
            if self.broken {
                return Err(DiscoveryError::Unavailable("driver down".into()));
            }
            Ok(self.table.clone())
        }
        fn port_scan(&mut self, host: &str) -> Result<Vec<u16>, DiscoveryError> {
            if self.broken {
                return Err(DiscoveryError::Unavailable("driver down".into()));
            }
            Ok(demo_hosts()
                .into_iter()
                .find(|h| h.ip == host)
                .map(|h| h.open_ports)
                .unwrap_or_default())
        }
        fn probe(&mut self, _host: &str, port: u16) -> Result<Option<String>, DiscoveryError> {
            let svc = match port {
                21 => Some("ftp".to_string()),
                22 => Some("ssh".to_string()),
                23 => Some("telnet".to_string()),
                80 => Some("http".to_string()),
                443 => Some("https".to_string()),
                445 => Some("smb".to_string()),
                _ => None,
            };
            Ok(svc)
        }
    }

    #[test]
    fn cidr_membership_is_exact_and_fail_closed() {
        assert!(in_cidr("10.0.0.1", "10.0.0.0/24").unwrap());
        assert!(in_cidr("10.0.0.255", "10.0.0.0/24").unwrap());
        assert!(!in_cidr("10.0.1.1", "10.0.0.0/24").unwrap());
        assert!(in_cidr("10.0.0.9", "10.0.0.9/32").unwrap());
        assert!(!in_cidr("10.0.0.10", "10.0.0.9/32").unwrap());
        assert!(in_cidr("8.8.8.8", "0.0.0.0/0").unwrap());
        // Fail closed on everything malformed — no silent partial scope.
        assert!(in_cidr("10.0.0.1", "10.0.0.0").is_err());
        assert!(in_cidr("10.0.0.1", "10.0.0.0/x").is_err());
        assert!(in_cidr("10.0.0.1", "10.0.0.0/33").is_err());
        assert!(in_cidr("10.0.0.256", "10.0.0.0/24").is_err());
        assert!(in_cidr("10.0.0", "10.0.0.0/24").is_err());
    }

    /// One dispatch-gate call with the request shape the engine uses
    /// (mirrors the sim helper): verify + publish denials on the bus.
    #[allow(clippy::too_many_arguments)]
    fn gate(
        catalog: &Catalog,
        arms: &crate::dispatch::Arms,
        scope: &ScopePolicy,
        retry: &RetryPolicy,
        state: &mut DispatchState,
        action_id: &str,
        params: serde_json::Value,
        now: u64,
        open_ports: Option<&[u16]>,
        bus: &mut EventBus,
    ) -> bool {
        use crate::dispatch::{Decision, DispatchRequest};
        let req = DispatchRequest {
            action_id,
            params: serde_json::from_value(params).expect("test params are valid JSON"),
            ssid: None,
            rssi: None,
            open_ports,
        };
        match crate::dispatch::check(catalog, arms, scope, retry, state, req, now, 30, 1_000) {
            Decision::Allowed => true,
            Decision::Denied(reason) => {
                bus.publish(EngineEvent::DispatchDenied {
                    action: action_id.to_string(),
                    reason,
                });
                false
            }
        }
    }

    /// Sweep contract: CIDR-scoped, capped, deduplicated, ARP-first — and
    /// new-host detection is an event (§8.4 Ragnar pattern): first
    /// sighting publishes, later sweeps stay quiet for known hosts.
    #[test]
    fn sweep_is_cidr_scoped_capped_and_detects_new_hosts() {
        let mut disc = Discovery::new();
        let mut driver = FakeDiscoveryView::new();
        let mut bus = EventBus::new();

        let hosts = disc
            .sweep(&mut driver, "10.0.0.0/24", 64, &mut bus)
            .expect("sweep ok");
        let ips: Vec<&str> = hosts.iter().map(|h| h.ip.as_str()).collect();
        assert_eq!(ips.len(), 4, "out-of-scope 192.168.1.5 never enters");
        assert!(hosts.iter().all(|h| h.mac.is_some()), "ARP gives MACs");
        let new_events: Vec<_> = bus
            .events()
            .iter()
            .filter(|e| matches!(e, EngineEvent::NewHostDetected { .. }))
            .collect();
        assert_eq!(new_events.len(), 4, "first sweep: all four are new");

        // Second sweep: known IPs stay quiet (no re-attack trigger spam).
        let n = bus.events().len();
        let hosts2 = disc
            .sweep(&mut driver, "10.0.0.0/24", 64, &mut bus)
            .expect("sweep ok");
        assert_eq!(hosts2.len(), 4);
        assert_eq!(bus.events().len(), n, "known hosts publish nothing");

        // Cap: a fresh discovery only sees the first `max_hosts` entries —
        // the rest stay unknown (capped-out hosts are not "seen").
        let mut disc2 = Discovery::new();
        let hosts3 = disc2
            .sweep(&mut driver, "10.0.0.0/24", 2, &mut bus)
            .expect("sweep ok");
        assert_eq!(hosts3.len(), 2);
        assert!(
            !disc2.is_known("10.0.0.52"),
            "capped-out hosts stay unknown"
        );
        assert!(disc2.is_known("10.0.0.20"));
    }

    /// Identify contract + the verification-policy seam: probe output →
    /// verified inventory → dispatch port-condition gating. The scan's
    /// verified `open_ports` is exactly what the gate consumes: matching
    /// attacks pass, mismatched ones are denied, and *unverified* port
    /// state fails closed (parity row 3, connector level).
    #[test]
    fn identify_output_feeds_attack_gating() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let mut disc = Discovery::new();
        let mut driver = FakeDiscoveryView::new();
        let mut bus = EventBus::new();

        // Identify the crack target: verified ports + probe services.
        let h = disc
            .identify(&mut driver, "10.0.0.52", 16)
            .expect("identify ok");
        assert_eq!(h.open_ports, vec![22, 23], "verified scan output");
        assert_eq!(h.services, vec!["ssh", "telnet"], "probe-identified");

        // The parent gate needs an identify success for this target —
        // exactly what the identify pass produces.
        let arms = parity_arms();
        let scope = ScopePolicy::default();
        let retry = RetryPolicy::default();
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "10.0.0.52", T0);
        let params = serde_json::json!({"host": "10.0.0.52", "port": 22, "wordlist": "small"});

        // Verified open SSH → the port-condition gate admits the attack.
        let ok = gate(
            &catalog,
            &arms,
            &scope,
            &retry,
            &mut state,
            "attack.bruteforce_ssh",
            params.clone(),
            T0,
            Some(&h.open_ports),
            &mut bus,
        );
        assert!(ok, "verified port state admits the matched attack");

        // Same attack, port state from a *different* host's scan → denied.
        let other = disc
            .identify(&mut driver, "10.0.0.20", 16)
            .expect("identify ok");
        let denied = gate(
            &catalog,
            &arms,
            &scope,
            &retry,
            &mut state,
            "attack.bruteforce_ssh",
            params.clone(),
            T0,
            Some(&other.open_ports),
            &mut bus,
        );
        assert!(!denied, "mismatched port state is denied");

        // Unverified (None) fails closed — unknown = HIGH, no guessing.
        let unverified = gate(
            &catalog,
            &arms,
            &scope,
            &retry,
            &mut state,
            "attack.bruteforce_ssh",
            params,
            T0,
            None,
            &mut bus,
        );
        assert!(!unverified, "unverified port state fails closed");
        let reasons: Vec<String> = bus
            .events()
            .iter()
            .filter_map(|e| match e {
                EngineEvent::DispatchDenied { reason, .. } => Some(reason.clone()),
                _ => None,
            })
            .collect();
        assert!(reasons.iter().any(|r| r.contains("port condition")));
        assert!(reasons.iter().any(|r| r.contains("fail-closed")));
    }

    /// Fail-closed I/O: a broken driver ends both passes with `Err` and
    /// publishes nothing; a malformed CIDR is refused before any I/O.
    #[test]
    fn driver_and_input_errors_fail_closed() {
        let mut disc = Discovery::new();
        let mut broken = FakeDiscoveryView::new();
        broken.broken = true;
        let mut bus = EventBus::new();

        let e = disc
            .sweep(&mut broken, "10.0.0.0/24", 64, &mut bus)
            .expect_err("broken driver fails closed");
        assert!(matches!(e, DiscoveryError::Unavailable(_)));
        assert!(disc
            .sweep(&mut broken, "10.0.0.0/24", 64, &mut bus)
            .is_err());
        assert!(disc.identify(&mut broken, "10.0.0.52", 16).is_err());
        assert!(bus.events().is_empty(), "no events from failed passes");
        assert!(!disc.is_known("10.0.0.52"), "failed sweeps record nothing");

        // Malformed CIDR: refused before spending I/O (even with a healthy
        // driver the sweep errors and the known set stays empty).
        let mut healthy = FakeDiscoveryView::new();
        let e = disc
            .sweep(&mut healthy, "not-a-cidr", 64, &mut bus)
            .expect_err("malformed cidr fails closed");
        assert!(matches!(e, DiscoveryError::MalformedInput(_)));
        assert!(bus.events().is_empty());
    }

    /// Discovery → orchestrator input contract (producer→consumer wiring):
    /// sweep + identify connector output, bridged through
    /// [`DiscoveredHost::to_engine_host`], feeds the post-join loop — the
    /// pipeline identifies and attacks from connector output alone, with
    /// new-host detection riding the event spine.
    #[test]
    fn discovery_output_feeds_the_post_join_loop() {
        use crate::engine::{EngineConfig, EngineIo, Orchestrator};
        use crate::join::{JoinState, JoinSupervisor};
        use crate::loot::PowerState;
        use crate::sim::FakeHost;
        use crate::sim::{DemoJoinView, DEMO_JOIN_SSID};

        let catalog = Catalog::load_generated().expect("generated catalog");
        let mut disc = Discovery::new();
        let mut driver = FakeDiscoveryView::new();
        let mut bus = EventBus::new();

        // Join precondition through the join seam (fbd742f).
        let mut joiner = JoinSupervisor::new();
        joiner.provision(DEMO_JOIN_SSID);
        let mut view = DemoJoinView::new();
        joiner.sync(&mut view, &mut bus).expect("join");

        let mut orch = Orchestrator::new();
        orch.join = JoinState::joined(DEMO_JOIN_SSID);

        // Sweep + identify → the engine's host view.
        let swept = disc
            .sweep(&mut driver, "10.0.0.0/24", 64, &mut bus)
            .expect("sweep ok");
        assert_eq!(swept.len(), 4);
        let mut hosts: Vec<FakeHost> = Vec::new();
        for h in &swept {
            let id = disc.identify(&mut driver, &h.ip, 16).expect("identify ok");
            hosts.push(id.to_engine_host(0)); // vulns are vuln_scan's book
        }

        // The loop runs on the real-I/O seam bundle (m3 wiring): sim
        // fakes stand in for the device's service/file bindings.
        let connector: std::sync::Arc<std::sync::Mutex<dyn crate::attack::ServiceConnector>> =
            std::sync::Arc::new(std::sync::Mutex::new(crate::sim::DemoConnector));
        let exfil_source = crate::sim::DemoExfilSource;
        let tax_root = std::env::temp_dir().join(format!(
            "wifikitty-discovery-tax-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&tax_root).expect("temp root");
        let store = crate::loot::LootStore::new(&tax_root);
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
            &ScopePolicy::default(),
            &RetryPolicy::default(),
            &EngineConfig::default(),
            T0,
            &io,
            &mut bus,
        )
        .expect("epoch ok");
        std::fs::remove_dir_all(&tax_root).ok();
        assert!(
            !orch.identified.is_empty(),
            "the pipeline identified hosts from connector output"
        );
        assert!(
            bus.events()
                .iter()
                .any(|e| matches!(e, EngineEvent::NewHostDetected { .. })),
            "new-host detection rides the spine"
        );
        assert!(
            bus.events()
                .iter()
                .any(|e| matches!(e, EngineEvent::HostsDiscovered { hosts: 4 })),
            "the sweep inventory reaches the loop"
        );
    }
}
