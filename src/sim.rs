//! Hardware-free simulation harness (PROJECT_PLAN.md §7 / §9-M0 exit demo).
//!
//! Fake APs behind a scripted [`RadioDriver`] implementation (the ADR-0003
//! seam), verified capture acceptance, manifest transitions, dispatch
//! gating, and a fake cracker — the whole capture/reward loop runs under
//! `cargo test` and `cargo run -- sim` with zero hardware. The parity hunt
//! (§docs/bjorn-parity.md) additionally runs the post-join network-attack
//! pipeline: discover → identify → vuln-scan → brute-force
//! (port-conditioned) → exfil → loot, exercising every dispatch gate. The
//! real monitor-mode driver implements the same [`RadioDriver`] contracts
//! later (§9-M1); contract tests pin both sides of every seam (§7).

use crate::attack::{AttackError, AttackOutcome, ServiceConnector};
use crate::capture_engine::{CaptureConfig, CaptureEngine};
use crate::catalog::Catalog;
use crate::crack_sync::ClosureBackend;
use crate::dispatch::{
    self, Arms, Decision, DispatchRequest, DispatchState, RetryPolicy, ScopePolicy,
};
use crate::event_bus::{EngineEvent, EventBus};
use crate::loot::{ExfilSource, LootError};
use crate::manifest::ManifestStore;
use crate::radio::{
    select_lever, BssInfo, CaptureEvidence, Lever, RadioDriver, RadioError, RadioPhase,
};

/// Fixed clock for deterministic demos and tests.
pub const DEMO_NOW_EPOCH_S: u64 = 1_700_000_000;

pub use crate::rewards::{XP_PER_CRACK, XP_PER_SERVICE_CRACK};

#[derive(Debug, Clone)]
pub struct FakeAp {
    pub bssid: String,
    pub ssid: String,
    pub channel: u16,
    pub pmf: bool,
    pub clients: u32,
    /// Whether the fake cracker succeeds on this AP.
    pub crackable: bool,
}

/// PMF-aware lever selection (ADR-0006) — delegates to the single policy
/// source [`select_lever`] so sim and real capture loops cannot drift.
pub fn pick_lever(ap: &FakeAp) -> &'static str {
    select_lever(ap.pmf).name()
}

/// Map a lever name to its catalog action id (codegen-enforced catalog).
pub fn lever_action(lever: &str) -> &'static str {
    Lever::from_name(lever).map_or("capture.pmkid_quiet_assoc", |l| l.action_id())
}

/// Scripted fake radio driver (the ADR-0003 seam): monitor-mode behavior
/// over [`FakeAp`]s. Real hardware drivers implement [`RadioDriver`] over a
/// monitor interface under a watchdog; the contracts — phase gating, scan
/// output, evidence shape — are identical, which is the point of the seam.
#[derive(Debug)]
pub struct FakeRadioDriver {
    aps: Vec<FakeAp>,
    phase: RadioPhase,
    /// BSSes whose evidence is always unusable (empty) — the
    /// collision/weak-signal case real monitors hit; the acceptance seam
    /// rejects it and the prescan blacklist reacts (§8.3).
    dead_bssids: Vec<String>,
}

impl FakeRadioDriver {
    pub fn new(aps: Vec<FakeAp>) -> Self {
        Self {
            aps,
            phase: RadioPhase::Monitor,
            dead_bssids: Vec::new(),
        }
    }

    /// Driver variant with scripted dead BSSes (see [`FakeRadioDriver`]).
    pub fn with_dead_bssids(aps: Vec<FakeAp>, dead_bssids: Vec<String>) -> Self {
        Self {
            aps,
            phase: RadioPhase::Monitor,
            dead_bssids,
        }
    }

    /// Scripted evidence for one lever on one BSS: deterministic per
    /// (lever, PMF, client-presence) so contract tests can pin the wiring.
    /// Stimulus levers never fabricate handshakes without clients; PMKID
    /// solicitation is client-free by design; passive listening only
    /// overhears background frames.
    fn evidence_for(&self, lever: Lever, ap: &FakeAp) -> CaptureEvidence {
        let mut ev = CaptureEvidence {
            bssid: ap.bssid.clone(),
            ssid: ap.ssid.clone(),
            channel: ap.channel,
            pmf: ap.pmf,
            ..CaptureEvidence::default()
        };
        if self.dead_bssids.iter().any(|d| d == &ap.bssid) {
            // Unusable material: nothing decoded, nothing solicited back.
            return ev;
        }
        match lever {
            Lever::PmkidSolicit => ev.pmkid_count = 1,
            Lever::Passive => ev.partial_frames = 4,
            Lever::QuietAssoc | Lever::CsaLure => {
                if ap.pmf {
                    // 802.11w suppresses deauth-style elicitation: the
                    // association-level capture yields PMKIDs.
                    ev.pmkid_count = 1;
                } else if ap.clients > 0 {
                    // A client completes the 4-way exchange → full M1+M2.
                    ev.eapol_m1 = true;
                    ev.eapol_m2 = true;
                } else {
                    ev.partial_frames = 2;
                }
            }
            Lever::QosNull => {
                if ap.clients > 0 {
                    ev.eapol_m1 = true;
                    ev.eapol_m2 = true;
                } else {
                    ev.partial_frames = 2;
                }
            }
        }
        ev
    }
}

impl RadioDriver for FakeRadioDriver {
    fn phase(&self) -> RadioPhase {
        self.phase
    }

    fn set_phase(&mut self, phase: RadioPhase) {
        self.phase = phase;
    }

    fn scan(&mut self) -> Result<Vec<BssInfo>, RadioError> {
        if self.phase != RadioPhase::Monitor {
            return Err(RadioError::WrongPhase(self.phase));
        }
        Ok(self
            .aps
            .iter()
            .map(|ap| BssInfo {
                bssid: ap.bssid.clone(),
                ssid: ap.ssid.clone(),
                channel: ap.channel,
                pmf: ap.pmf,
                clients: ap.clients,
            })
            .collect())
    }

    fn apply_lever(&mut self, lever: Lever, bssid: &str) -> Result<CaptureEvidence, RadioError> {
        if self.phase != RadioPhase::Monitor {
            return Err(RadioError::WrongPhase(self.phase));
        }
        let ap = self
            .aps
            .iter()
            .find(|a| a.bssid == bssid)
            .ok_or_else(|| RadioError::UnknownBssid(bssid.to_string()))?;
        Ok(self.evidence_for(lever, ap))
    }
}

/// Three simulated APs: an open-client home network, a PMF-protected cafe,
/// and an empty lab AP — client-less, so the pre-scan gate escalates it to
/// the client-free PMKID-solicitation lever (§8.2/§8.3) and the fake
/// cracker fails on it (proving no false-positive XP on the demo path)
/// (pwnagotchi-zero battery-saver pattern).
pub fn demo_aps() -> Vec<FakeAp> {
    vec![
        FakeAp {
            bssid: "02:aa:bb:00:00:01".into(),
            ssid: "mesh-home".into(),
            channel: 6,
            pmf: false,
            clients: 2,
            crackable: true,
        },
        FakeAp {
            bssid: "02:aa:bb:00:00:02".into(),
            ssid: "cafe-guest".into(),
            channel: 11,
            pmf: true,
            clients: 1,
            crackable: true,
        },
        FakeAp {
            bssid: "02:aa:bb:00:00:03".into(),
            ssid: "lab-empty".into(),
            channel: 1,
            pmf: false,
            clients: 0,
            crackable: false,
        },
    ]
}

/// Arms for the demo run: everything except `exfil`, so the dispatch demo
/// shows both the parent gate and the default-off arm denying work.
pub fn demo_arms() -> Arms {
    Arms::new(
        [
            "deauth",
            "pmkid_solicit",
            "assoc",
            "join_attack",
            "crack_upload",
        ]
        .into_iter()
        .map(String::from),
    )
}

#[derive(Debug)]
pub struct SimOutput {
    pub events: Vec<EngineEvent>,
    pub manifest: ManifestStore,
    pub total_xp: i32,
}

#[allow(clippy::too_many_arguments)]
fn dispatch(
    catalog: &Catalog,
    arms: &Arms,
    scope: &ScopePolicy,
    retry: &RetryPolicy,
    state: &mut DispatchState,
    action_id: &str,
    params: serde_json::Value,
    now: u64,
    open_ports: Option<&[u16]>,
    bus: &mut EventBus,
) -> bool {
    let req = DispatchRequest {
        action_id,
        params: serde_json::from_value(params).expect("sim params are valid JSON"),
        ssid: None,
        rssi: None,
        open_ports,
    };
    match dispatch::check(catalog, arms, scope, retry, state, req, now, 30, 1_000) {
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

/// Run one scripted hunt epoch end-to-end and return the event log +
/// resulting manifest. The M0 exit demo, now running on the M1 capture
/// engine (§9-M1): catalog validates, the whole capture → verify →
/// manifest → crack-sync → reward loop runs through the injected seams,
/// zero hardware, one implementation shared with tests and device.
pub fn run_scripted_hunt(catalog: &Catalog, aps: &[FakeAp]) -> SimOutput {
    let mut bus = EventBus::new();
    let arms = demo_arms();
    let scope = ScopePolicy::default();
    let retry = RetryPolicy::default();
    let now = DEMO_NOW_EPOCH_S;

    // The demo runs on the M1 capture engine itself: one capture-loop
    // implementation for demos, tests, and device — scan → pre-scan
    // gating → lever work → verified acceptance → durable manifest →
    // crack-sync → reward, all through injected seams (§7/§8.3).
    let mut engine = CaptureEngine::new();
    let mut driver = FakeRadioDriver::new(aps.to_vec());
    let cfg = CaptureConfig::default();
    let mut oracle =
        ClosureBackend(|bssid: &str| aps.iter().any(|a| a.bssid == bssid && a.crackable));
    let report = engine
        .epoch(
            catalog,
            &arms,
            &scope,
            &retry,
            &cfg,
            now,
            &mut driver,
            &mut oracle,
            &mut bus,
        )
        .expect("scripted hunt epoch");

    // Dispatch-gate bookkeeping for the demo block below (the engine
    // keeps its own per-run dispatch state internally).
    let mut state = DispatchState::default();

    // --- Parent/child gating + arm demo on the first captured host ---
    if let Some(first) = aps.first() {
        let host = "10.0.0.5";
        // Verified scan state for the port-conditioned brute-force child.
        let ssh_ports = [22u16];
        // Gated child: denied until identify_services succeeds for this host.
        dispatch(
            catalog,
            &arms,
            &scope,
            &retry,
            &mut state,
            "attack.bruteforce_ssh",
            serde_json::json!({"host": host, "port": 22, "wordlist": "small"}),
            now,
            Some(&ssh_ports),
            &mut bus,
        );
        if dispatch(
            catalog,
            &arms,
            &scope,
            &retry,
            &mut state,
            "attack.identify_services",
            serde_json::json!({"host": host}),
            now,
            None,
            &mut bus,
        ) {
            state.note_success("attack.identify_services", host, now);
            if dispatch(
                catalog,
                &arms,
                &scope,
                &retry,
                &mut state,
                "attack.bruteforce_ssh",
                serde_json::json!({"host": host, "port": 22, "wordlist": "small"}),
                now,
                Some(&ssh_ports),
                &mut bus,
            ) {
                state.note_success("attack.bruteforce_ssh", host, now);
                // Exfil child: ungated now, but its arm (`exfil`) is
                // default-off in the demo — the denial is the point.
                dispatch(
                    catalog,
                    &arms,
                    &scope,
                    &retry,
                    &mut state,
                    "attack.exfil_file",
                    serde_json::json!({
                        "host": host,
                        "path": "/tmp/loot.txt",
                        "max_bytes": 1_048_576
                    }),
                    now,
                    None,
                    &mut bus,
                );
            }
        }
        let _ = first; // (host identity is synthetic in M0)
    }

    SimOutput {
        events: bus.events().to_vec(),
        manifest: engine.manifest.clone(),
        total_xp: report.xp_delta,
    }
}

// ---------------------------------------------------------------------------
// Parity hunt: the post-join network-attack pipeline (docs/bjorn-parity.md).
// ---------------------------------------------------------------------------

/// A fake network host with verified open ports and a vuln count.
#[derive(Debug, Clone)]
pub struct FakeHost {
    pub ip: String,
    pub open_ports: Vec<u16>,
    pub vulns: u32,
}

/// Four fake hosts exercising every gate:
///  - 10.0.0.20 printer: no SSH → port-condition denial
///  - 10.0.0.31 nas: ftp+smb, one failed attempt → retry cooldown demo
///  - 10.0.0.52 labbox: ssh+telnet, the crack+exfil target
///  - 10.0.0.9 legacy: blacklisted → scope denial
pub fn demo_hosts() -> Vec<FakeHost> {
    vec![
        FakeHost {
            ip: "10.0.0.20".into(),
            open_ports: vec![80, 443],
            vulns: 1,
        },
        FakeHost {
            ip: "10.0.0.31".into(),
            open_ports: vec![21, 445],
            vulns: 2,
        },
        FakeHost {
            ip: "10.0.0.52".into(),
            open_ports: vec![22, 23],
            vulns: 0,
        },
        FakeHost {
            ip: "10.0.0.9".into(),
            open_ports: vec![23],
            vulns: 0,
        },
    ]
}

/// Demo service connector (the m3 attack-seam fake): cracks exactly what
/// [`crate::engine::demo_oracle`] says — the labbox yields SSH, the NAS
/// yields FTP+SMB. The device binds real SSH/FTP/HTTP/SMB probes behind
/// the same [`ServiceConnector`] trait; the contracts (watchdog budget =
/// catalog `timeout_s`, fail-closed errors, gated input shape) are
/// identical, which is the point of the seam.
#[derive(Debug, Default)]
pub struct DemoConnector;

impl ServiceConnector for DemoConnector {
    fn bruteforce(
        &mut self,
        host: &str,
        service: &str,
        _port: u16,
        _wordlist: &str,
    ) -> Result<AttackOutcome, AttackError> {
        let cracked = crate::engine::demo_oracle(host, service);
        Ok(AttackOutcome {
            cracked,
            credential: cracked.then(|| ("pi".to_string(), "wifikitty-demo".to_string())),
            attempts: 8,
        })
    }
}

/// Demo exfil source: deterministic blobs derived from the requested
/// path (≤64 bytes, capped at `max_bytes`), standing in for the device's
/// real per-service file fetches behind the same [`ExfilSource`] trait.
/// The 64-byte size preserves the pre-wiring engine demo's loot count.
#[derive(Debug, Default)]
pub struct DemoExfilSource;

impl ExfilSource for DemoExfilSource {
    fn read(&self, _host: &str, path: &str, max_bytes: u64) -> Result<Vec<u8>, LootError> {
        let mut blob: Vec<u8> = path.as_bytes().iter().take(64).copied().collect();
        blob.resize(64, 0);
        blob.truncate(max_bytes as usize);
        Ok(blob)
    }
}

/// Fake e-ink surface (the display-side analog of the other demo
/// fakes): records every rendered frame byte-identically;
/// [`FakeEinkSurface::with_broken`] is the fail-closed case. The
/// device binds the target e-ink HAT behind the same
/// [`crate::eink::EinkDriver`] trait — the contracts are identical,
/// which is the point of the seam.
#[derive(Debug, Default)]
pub struct FakeEinkSurface {
    /// Every frame the driver accepted, in order.
    pub frames: Vec<crate::eink::Face>,
    broken: bool,
}

impl FakeEinkSurface {
    pub fn new() -> Self {
        Self::default()
    }

    /// Driver variant that malfunctions on every call (the fail-closed
    /// case: an `Err` value, never a partial frame log).
    pub fn with_broken() -> Self {
        FakeEinkSurface {
            broken: true,
            ..Self::default()
        }
    }
}

impl crate::eink::EinkDriver for FakeEinkSurface {
    fn render(&mut self, face: &crate::eink::Face) -> Result<(), crate::eink::EinkError> {
        if self.broken {
            return Err(crate::eink::EinkError::Unavailable("panel down".into()));
        }
        self.frames.push(face.clone());
        Ok(())
    }
}

/// Scripted discovery network view (the discovery-side analog of
/// [`FakeRadioDriver`]/[`DemoJoinView`]): the ARP table and port scans
/// match [`demo_hosts`] (the same scripted network the attack pipeline
/// hunts), probes map ports to service names, and an out-of-scope subnet
/// entry exercises CIDR scoping. The device binds the real ARP/scan/probe
/// implementation behind the same [`crate::discovery::DiscoveryDriver`]
/// trait — the contracts are identical, which is the point of the seam.
#[derive(Debug)]
pub struct DemoDiscoveryView {
    table: Vec<(String, String)>,
    broken: bool,
}

impl Default for DemoDiscoveryView {
    fn default() -> Self {
        DemoDiscoveryView {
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

impl DemoDiscoveryView {
    pub fn new() -> Self {
        Self::default()
    }

    /// Driver variant that malfunctions on every call (the fail-closed
    /// case: a driver error ends both passes with `Err`, never a
    /// partial inventory).
    pub fn with_broken() -> Self {
        DemoDiscoveryView {
            broken: true,
            ..Self::default()
        }
    }
}

impl crate::discovery::DiscoveryDriver for DemoDiscoveryView {
    fn arp_table(&mut self) -> Result<Vec<(String, String)>, crate::discovery::DiscoveryError> {
        if self.broken {
            return Err(crate::discovery::DiscoveryError::Unavailable(
                "driver down".into(),
            ));
        }
        Ok(self.table.clone())
    }
    fn port_scan(&mut self, host: &str) -> Result<Vec<u16>, crate::discovery::DiscoveryError> {
        if self.broken {
            return Err(crate::discovery::DiscoveryError::Unavailable(
                "driver down".into(),
            ));
        }
        Ok(demo_hosts()
            .into_iter()
            .find(|h| h.ip == host)
            .map(|h| h.open_ports)
            .unwrap_or_default())
    }
    fn probe(
        &mut self,
        _host: &str,
        port: u16,
    ) -> Result<Option<String>, crate::discovery::DiscoveryError> {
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

/// The demo STA network the join-driver seams join (§8.4/§8.6).
pub const DEMO_JOIN_SSID: &str = "mesh-home";

/// Scripted join network view for host demos/tests (the join-side analog
/// of [`FakeRadioDriver`]): `mesh-home` visible and joinable, plus weaker
/// unprovisioned noise so target selection is exercised. The device binds
/// the real STA/portal implementation behind the same [`JoinDriver`] trait.
#[derive(Debug, Default)]
pub struct DemoJoinView {
    pub connected: Option<String>,
    pub portal: bool,
    pub join_calls: Vec<String>,
    pub portal_ups: u32,
}

impl DemoJoinView {
    pub fn new() -> Self {
        Self::default()
    }
}

impl crate::join::JoinDriver for DemoJoinView {
    fn link_state(&mut self) -> Result<Option<String>, crate::join::JoinError> {
        Ok(self.connected.clone())
    }
    fn scan_networks(&mut self) -> Result<Vec<crate::join::NetworkInfo>, crate::join::JoinError> {
        Ok(vec![
            crate::join::NetworkInfo {
                ssid: DEMO_JOIN_SSID.into(),
                rssi_dbm: -40,
            },
            crate::join::NetworkInfo {
                ssid: "neighbor-guest".into(),
                rssi_dbm: -70,
            },
        ])
    }
    fn join(&mut self, ssid: &str) -> Result<(), crate::join::JoinError> {
        self.join_calls.push(ssid.to_string());
        if self.portal {
            return Err(crate::join::JoinError::PortalMode);
        }
        if ssid != DEMO_JOIN_SSID {
            return Err(crate::join::JoinError::Unavailable(format!(
                "network `{ssid}` not joinable in demo view"
            )));
        }
        self.connected = Some(ssid.to_string());
        Ok(())
    }
    fn leave(&mut self) -> Result<(), crate::join::JoinError> {
        self.connected = None;
        Ok(())
    }
    fn portal_up(&mut self) -> Result<(), crate::join::JoinError> {
        self.portal = true;
        self.connected = None;
        self.portal_ups += 1;
        Ok(())
    }
    fn portal_down(&mut self) -> Result<(), crate::join::JoinError> {
        self.portal = false;
        Ok(())
    }
}

/// Parity-hunt arms: the join-attack toolkit plus the exfil arm (armed
/// here — the capture demo keeps it default-off to show the denial).
pub fn parity_arms() -> Arms {
    Arms::new(["join_attack", "exfil"].into_iter().map(String::from))
}

#[derive(Debug)]
pub struct ParityOutput {
    pub events: Vec<EngineEvent>,
    /// (loot path, bytes) recorded into the loot taxonomy.
    pub loot: Vec<(String, u64)>,
    /// (host, service) credentials cracked during the hunt.
    pub cracked_services: Vec<(String, &'static str)>,
    pub total_xp: i32,
}

/// Run the full post-join attack pipeline over [`demo_hosts`]:
/// discover → identify → vuln-scan → port-conditioned brute force →
/// exfil → loot records, with every dispatch-gate denial path exercised
/// (parent gate, port condition fail-closed, blacklist, retry cooldown).
pub fn run_parity_hunt(catalog: &Catalog, hosts: &[FakeHost]) -> ParityOutput {
    let mut bus = EventBus::new();
    let mut state = DispatchState::default();
    let arms = parity_arms();
    let scope = ScopePolicy {
        deny_hosts: vec!["10.0.0.9".into()],
        ..ScopePolicy::default()
    };
    let retry = RetryPolicy::default();
    let mut now = DEMO_NOW_EPOCH_S;
    let mut loot: Vec<(String, u64)> = Vec::new();
    let mut cracked: Vec<(String, &'static str)> = Vec::new();
    let mut total_xp = 0;

    let d = |catalog: &Catalog,
             state: &mut DispatchState,
             action: &str,
             params: serde_json::Value,
             now: u64,
             ports: Option<&[u16]>,
             bus: &mut EventBus|
     -> bool {
        dispatch(
            catalog, &arms, &scope, &retry, state, action, params, now, ports, bus,
        )
    };

    // Parent-gate denial demo: vuln_scan before any identify success.
    d(
        catalog,
        &mut state,
        "attack.vuln_scan",
        serde_json::json!({"host": "10.0.0.20", "profile": "quick"}),
        now,
        None,
        &mut bus,
    );

    // Discovery.
    if d(
        catalog,
        &mut state,
        "network.discover_hosts",
        serde_json::json!({"cidr": "10.0.0.0/24", "max_hosts": 64}),
        now,
        None,
        &mut bus,
    ) {
        bus.publish(EngineEvent::HostsDiscovered { hosts: hosts.len() });
    }

    // Identify pass (per-target parent success; blacklist denial on .9).
    for h in hosts {
        if d(
            catalog,
            &mut state,
            "attack.identify_services",
            serde_json::json!({"host": h.ip}),
            now,
            Some(&h.open_ports),
            &mut bus,
        ) {
            state.note_success("attack.identify_services", &h.ip, now);
        }
    }

    // Vuln scans on identified hosts (per-target parent now satisfied).
    for h in hosts {
        if h.ip == "10.0.0.9" {
            continue; // blacklisted: never gets here anyway
        }
        if d(
            catalog,
            &mut state,
            "attack.vuln_scan",
            serde_json::json!({"host": h.ip, "profile": "quick"}),
            now,
            Some(&h.open_ports),
            &mut bus,
        ) {
            bus.publish(EngineEvent::VulnFindings {
                host: h.ip.clone(),
                count: h.vulns,
            });
        }
    }

    // Fail-closed demo: FTP against the NAS with *unverified* port state
    // (no scan data) is denied even though 21 is open there.
    let nas = hosts.iter().find(|h| h.ip == "10.0.0.31").expect("nas");
    d(
        catalog,
        &mut state,
        "attack.bruteforce_ftp",
        serde_json::json!({"host": nas.ip, "port": 21, "wordlist": "small"}),
        now,
        None,
        &mut bus,
    );

    // Port-condition denial: SSH on the printer (80/443 open, 22 closed).
    let printer = &hosts[0];
    d(
        catalog,
        &mut state,
        "attack.bruteforce_ssh",
        serde_json::json!({"host": printer.ip, "port": 22, "wordlist": "small"}),
        now,
        Some(&printer.open_ports),
        &mut bus,
    );

    // SSH crack on the labbox → unlocks the exfil child for that target.
    let labbox = hosts.iter().find(|h| h.ip == "10.0.0.52").expect("labbox");
    if d(
        catalog,
        &mut state,
        "attack.bruteforce_ssh",
        serde_json::json!({"host": labbox.ip, "port": 22, "wordlist": "small"}),
        now,
        Some(&labbox.open_ports),
        &mut bus,
    ) {
        state.note_success("attack.bruteforce_ssh", &labbox.ip, now);
        cracked.push((labbox.ip.clone(), "ssh"));
        total_xp += XP_PER_SERVICE_CRACK;
        bus.publish(EngineEvent::ServiceCracked {
            host: labbox.ip.clone(),
            service: "ssh",
        });
        bus.publish(EngineEvent::PetXp {
            amount: XP_PER_SERVICE_CRACK,
            reason: format!("service credential cracked: ssh@{}", labbox.ip),
        });
        if d(
            catalog,
            &mut state,
            "attack.exfil_file",
            serde_json::json!({
                "host": labbox.ip,
                "path": "/home/lab/.ssh/id_ed25519",
                "max_bytes": 1_048_576
            }),
            now,
            None,
            &mut bus,
        ) {
            let bytes = 411u64;
            loot.push(("/loot/data_stolen/id_ed25519".to_string(), bytes));
            bus.publish(EngineEvent::LootRecorded {
                path: "/loot/data_stolen/id_ed25519".to_string(),
                bytes,
            });
        }
    }

    // FTP on the NAS: first attempt fails → cooldown denial → retry allowed
    // after the virtual clock advances past the cooldown.
    if d(
        catalog,
        &mut state,
        "attack.bruteforce_ftp",
        serde_json::json!({"host": nas.ip, "port": 21, "wordlist": "small"}),
        now,
        Some(&nas.open_ports),
        &mut bus,
    ) {
        state.note_failure("attack.bruteforce_ftp", &nas.ip, now);
    }
    // Immediate retry: denied by the retry cooldown (Bjorn failed_retry_delay).
    d(
        catalog,
        &mut state,
        "attack.bruteforce_ftp",
        serde_json::json!({"host": nas.ip, "port": 21, "wordlist": "small"}),
        now,
        Some(&nas.open_ports),
        &mut bus,
    );
    now += retry.failed_cooldown_s + 1;
    if d(
        catalog,
        &mut state,
        "attack.bruteforce_ftp",
        serde_json::json!({"host": nas.ip, "port": 21, "wordlist": "small"}),
        now,
        Some(&nas.open_ports),
        &mut bus,
    ) {
        state.note_success("attack.bruteforce_ftp", &nas.ip, now);
        cracked.push((nas.ip.clone(), "ftp"));
        total_xp += XP_PER_SERVICE_CRACK;
        bus.publish(EngineEvent::ServiceCracked {
            host: nas.ip.clone(),
            service: "ftp",
        });
        bus.publish(EngineEvent::PetXp {
            amount: XP_PER_SERVICE_CRACK,
            reason: format!("service credential cracked: ftp@{}", nas.ip),
        });
    }

    // SMB on the NAS (445 open): succeeds first try.
    if d(
        catalog,
        &mut state,
        "attack.bruteforce_smb",
        serde_json::json!({"host": nas.ip, "port": 445, "wordlist": "small"}),
        now,
        Some(&nas.open_ports),
        &mut bus,
    ) {
        state.note_success("attack.bruteforce_smb", &nas.ip, now);
        cracked.push((nas.ip.clone(), "smb"));
        total_xp += XP_PER_SERVICE_CRACK;
        bus.publish(EngineEvent::ServiceCracked {
            host: nas.ip.clone(),
            service: "smb",
        });
        bus.publish(EngineEvent::PetXp {
            amount: XP_PER_SERVICE_CRACK,
            reason: format!("service credential cracked: smb@{}", nas.ip),
        });
    }

    // Telnet on the labbox (23 open): attempt made, credentials not found —
    // failure bookkeeping only (no cracked event).
    d(
        catalog,
        &mut state,
        "attack.bruteforce_telnet",
        serde_json::json!({"host": labbox.ip, "port": 23, "wordlist": "small"}),
        now,
        Some(&labbox.open_ports),
        &mut bus,
    );
    state.note_failure("attack.bruteforce_telnet", &labbox.ip, now);

    ParityOutput {
        events: bus.events().to_vec(),
        loot,
        cracked_services: cracked,
        total_xp,
    }
}

/// Convenience for `main` and tests: load the generated catalog and run
/// the demo hunt over [`demo_aps`].
pub fn run_demo(catalog: &Catalog) -> Result<SimOutput, String> {
    let out = run_scripted_hunt(catalog, &demo_aps());
    // Sanity: the demo must produce at least one capture and one crack,
    // and exercise both denial paths (parent gate + unarmed arm).
    if out
        .manifest
        .count_state(crate::manifest::ManifestState::Cracked)
        < 1
    {
        return Err("sim demo produced no cracked manifests".into());
    }
    let denials: Vec<&str> = out
        .events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::DispatchDenied { action, .. } => Some(action.as_str()),
            _ => None,
        })
        .collect();
    if !denials.contains(&"attack.bruteforce_ssh") || !denials.contains(&"attack.exfil_file") {
        return Err("sim demo did not exercise gating/arm denials".into());
    }
    Ok(out)
}

/// Sanity-checked parity hunt for `main` and tests: the pipeline must crack
/// at least two services, record loot, and exercise every new gate denial
/// (parent, port condition, blacklist, retry cooldown).
pub fn run_parity_demo(catalog: &Catalog) -> Result<ParityOutput, String> {
    let out = run_parity_hunt(catalog, &demo_hosts());
    if out.cracked_services.len() < 2 {
        return Err("parity hunt cracked fewer than 2 services".into());
    }
    if out.loot.is_empty() {
        return Err("parity hunt recorded no loot".into());
    }
    let reasons: Vec<String> = out
        .events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::DispatchDenied { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .collect();
    for needle in [
        "has not succeeded", // parent gate (per target)
        "fail-closed",       // port condition, unverified
        "port condition",    // port condition, closed port
        "blacklisted",       // host blacklist
        "cooldown",          // retry cooldown after failure
    ] {
        if !reasons.iter().any(|r| r.contains(needle)) {
            return Err(format!("parity hunt never exercised denial `{needle}`"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;
    use crate::manifest::{CaptureQuality, ManifestState};
    use crate::prescan::{prescan_gate, Blacklist, GateDecision};
    use crate::radio::accept_capture;

    #[test]
    fn lever_selection_is_pmf_aware() {
        let pmf = FakeAp {
            bssid: "x".into(),
            ssid: "x".into(),
            channel: 1,
            pmf: true,
            clients: 1,
            crackable: true,
        };
        let open = FakeAp {
            pmf: false,
            ..pmf.clone()
        };
        assert_eq!(pick_lever(&pmf), "csa_lure");
        assert_eq!(pick_lever(&open), "quiet_assoc");
    }

    /// M1 contract (PROJECT_PLAN §7/§8.3): driver output → verified capture
    /// acceptance → manifest, wired end-to-end through the seam; the graded
    /// quality survives the durable JSONL round-trip the manifest consumers
    /// read.
    #[test]
    fn driver_evidence_flows_to_verified_manifest() {
        let mut driver = FakeRadioDriver::new(demo_aps());
        let bsses = driver.scan().expect("monitor-phase scan");
        assert_eq!(bsses.len(), 3);
        let mut manifest = ManifestStore::new();
        for bss in &bsses {
            let lever = select_lever(bss.pmf);
            let evidence = driver.apply_lever(lever, &bss.bssid).expect("known bssid");
            let quality = accept_capture(&evidence).expect("demo APs yield usable evidence");
            manifest.record_capture(
                &bss.bssid,
                &bss.ssid,
                bss.channel,
                bss.pmf,
                quality,
                DEMO_NOW_EPOCH_S,
            );
        }
        // The PMF cafe grades PMKID (deauth suppressed → association-level
        // elicitation), the open home grades a full handshake, and the
        // client-less lab AP grades partial.
        assert_eq!(
            manifest.get("02:aa:bb:00:00:02").expect("cafe").quality,
            CaptureQuality::Pmkid
        );
        assert_eq!(
            manifest.get("02:aa:bb:00:00:01").expect("home").quality,
            CaptureQuality::Eapol
        );
        assert_eq!(
            manifest.get("02:aa:bb:00:00:03").expect("lab").quality,
            CaptureQuality::Partial
        );
        // Grading survives the durable round-trip.
        let parsed = ManifestStore::from_jsonl(&manifest.to_jsonl()).expect("roundtrip");
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed.get("02:aa:bb:00:00:02").unwrap().quality,
            CaptureQuality::Pmkid
        );
        assert_eq!(
            parsed.get("02:aa:bb:00:00:01").unwrap().quality,
            CaptureQuality::Eapol
        );
    }

    /// No false positives (§8.3): unverified evidence is rejected before the
    /// manifest; stimulus levers never fabricate handshakes without clients;
    /// unknown BSSIDs fail closed.
    #[test]
    fn unverified_evidence_never_reaches_manifest() {
        // Empty evidence → rejected, not a manifest row.
        assert!(accept_capture(&CaptureEvidence::default()).is_none());
        // A lone EAPOL M1 (no M2) is not a verified handshake.
        let m1_only = CaptureEvidence {
            eapol_m1: true,
            ..Default::default()
        };
        assert!(accept_capture(&m1_only).is_none());
        // Partial-only evidence grades Partial — recordable, never XP-tier.
        let partial = CaptureEvidence {
            partial_frames: 3,
            ..Default::default()
        };
        assert_eq!(accept_capture(&partial), Some(CaptureQuality::Partial));
        // Driver level: a stimulus lever on the client-less AP only
        // overhears background frames — no fabricated handshake.
        let mut driver = FakeRadioDriver::new(demo_aps());
        let ev = driver
            .apply_lever(Lever::QosNull, "02:aa:bb:00:00:03")
            .expect("known bssid");
        assert!(!ev.eapol_m1 && !ev.eapol_m2);
        assert_eq!(accept_capture(&ev), Some(CaptureQuality::Partial));
        // Unknown BSSIDs fail closed.
        assert!(matches!(
            driver.apply_lever(Lever::Passive, "02:aa:bb:00:00:ff"),
            Err(RadioError::UnknownBssid(_))
        ));
    }

    /// Every lever maps to a catalog action enforced by the single dispatch
    /// gate (codegen→Rust contract): transmit levers fail closed without
    /// their arm; passive is receive-only and always available.
    #[test]
    fn every_lever_dispatches_through_the_gate() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let scope = ScopePolicy::default();
        let retry = RetryPolicy::default();
        for lever in Lever::ALL {
            let spec = catalog
                .get(lever.action_id())
                .unwrap_or_else(|| panic!("{} missing from catalog", lever.action_id()));
            let params = serde_json::json!({"bssid": "02:aa:bb:00:00:01", "channel": 6});
            // Unarmed: transmit levers fail closed; passive is ungated.
            let mut state = DispatchState::default();
            let req = DispatchRequest {
                action_id: lever.action_id(),
                params: serde_json::from_value(params.clone()).expect("valid params"),
                ssid: None,
                rssi: None,
                open_ports: None,
            };
            let decision = dispatch::check(
                &catalog,
                &Arms::default(),
                &scope,
                &retry,
                &mut state,
                req,
                DEMO_NOW_EPOCH_S,
                30,
                1_000,
            );
            match lever {
                Lever::Passive => {
                    assert!(decision.is_allowed(), "passive is receive-only: ungated")
                }
                _ => {
                    let Decision::Denied(reason) = &decision else {
                        panic!("{lever} must fail closed without its arm");
                    };
                    assert!(
                        reason.contains("requires arm"),
                        "unexpected denial: {reason}"
                    );
                }
            }
            // Armed with the spec's declared arm, the same request flows.
            if let Some(arm) = &spec.arm_required {
                let armed = Arms::new([arm.clone()]);
                let mut state2 = DispatchState::default();
                let req2 = DispatchRequest {
                    action_id: lever.action_id(),
                    params: serde_json::from_value(params).expect("valid params"),
                    ssid: None,
                    rssi: None,
                    open_ports: None,
                };
                assert!(
                    dispatch::check(
                        &catalog,
                        &armed,
                        &scope,
                        &retry,
                        &mut state2,
                        req2,
                        DEMO_NOW_EPOCH_S,
                        30,
                        1_000
                    )
                    .is_allowed(),
                    "{} must dispatch once its arm `{arm}` is set",
                    lever.action_id()
                );
            }
        }
    }

    /// §8.2 time-slicing contract: capture work fails closed outside the
    /// monitor phase — the decider owns phase transitions, the driver never
    /// silently does the wrong thing.
    #[test]
    fn capture_fails_closed_outside_monitor_phase() {
        let mut driver = FakeRadioDriver::new(demo_aps());
        assert_eq!(driver.phase(), RadioPhase::Monitor);
        driver.set_phase(RadioPhase::Managed);
        assert!(matches!(
            driver.scan(),
            Err(RadioError::WrongPhase(RadioPhase::Managed))
        ));
        assert!(matches!(
            driver.apply_lever(Lever::QuietAssoc, "02:aa:bb:00:00:01"),
            Err(RadioError::WrongPhase(RadioPhase::Managed))
        ));
        driver.set_phase(RadioPhase::Monitor);
        assert!(driver.scan().is_ok());
        assert!(driver
            .apply_lever(Lever::QuietAssoc, "02:aa:bb:00:00:01")
            .is_ok());
    }

    #[test]
    fn demo_hunt_runs_end_to_end() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let out = run_demo(&catalog).expect("demo hunt");
        // Client-less lab AP escalates to client-free PMKID solicitation
        // (§8.2/§8.3): verified material is recorded and submitted — but
        // the fake cracker fails on it, so no false-positive XP (§8.3).
        assert!(out
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::CaptureVerified { bssid, .. }
                if bssid == "02:aa:bb:00:00:03")));
        assert_eq!(
            out.manifest
                .get("02:aa:bb:00:00:03")
                .expect("lab row")
                .quality,
            CaptureQuality::Pmkid
        );
        assert_eq!(
            out.manifest
                .get("02:aa:bb:00:00:03")
                .expect("lab row")
                .state,
            ManifestState::Submitted
        );
        // Two captures cracked, reward flowed to the pet; the lab AP
        // contributed zero XP.
        assert_eq!(out.manifest.count_state(ManifestState::Cracked), 2);
        assert_eq!(out.total_xp, 2 * XP_PER_CRACK);
        assert!(out.events.iter().any(|e| matches!(
            e,
            EngineEvent::Reward { delta, .. } if *delta == XP_PER_CRACK
        )));
    }

    #[test]
    fn parity_hunt_runs_end_to_end() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let out = run_parity_demo(&catalog).expect("parity hunt");
        // ssh + ftp + smb cracked on two hosts; loot recorded; XP flowed.
        assert!(out
            .cracked_services
            .contains(&("10.0.0.52".to_string(), "ssh")));
        assert!(out
            .cracked_services
            .contains(&("10.0.0.31".to_string(), "ftp")));
        assert_eq!(out.loot.len(), 1);
        assert_eq!(out.total_xp, 3 * XP_PER_SERVICE_CRACK);
        assert!(out
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::HostsDiscovered { hosts: 4 })));
        assert!(out
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::LootRecorded { bytes, .. } if *bytes > 0)));
    }

    /// §7/§8.3/§8.5 wiring contract — the full downstream chain: capture
    /// evidence → verified acceptance → manifest → durable persistence →
    /// reload (the replay boundary) → sidecar-gated crack-sync consumer →
    /// reward ledger. Partial-only captures are never uploaded; verified
    /// cracks flow XP exactly once per stream; consumer-side state
    /// transitions survive re-persistence (sync loss becomes replay).
    #[test]
    fn manifests_feed_sidecar_gated_crack_sync_and_reward() {
        use crate::rewards::RewardLedger;
        use crate::state_store::StateStore;
        use std::sync::{Arc, Mutex};

        // --- Producer: driver evidence → acceptance → manifest rows ---
        let aps = demo_aps();
        let mut driver = FakeRadioDriver::new(aps.clone());
        let bsses = driver.scan().expect("monitor-phase scan");
        let mut manifest = ManifestStore::new();
        for bss in &bsses {
            let lever = select_lever(bss.pmf);
            let evidence = driver.apply_lever(lever, &bss.bssid).expect("known bssid");
            let quality = accept_capture(&evidence).expect("demo APs yield usable evidence");
            manifest.record_capture(
                &bss.bssid,
                &bss.ssid,
                bss.channel,
                bss.pmf,
                quality,
                DEMO_NOW_EPOCH_S,
            );
        }
        assert_eq!(
            manifest.get("02:aa:bb:00:00:01").unwrap().quality,
            CaptureQuality::Eapol
        );
        assert_eq!(
            manifest.get("02:aa:bb:00:00:02").unwrap().quality,
            CaptureQuality::Pmkid
        );
        assert_eq!(
            manifest.get("02:aa:bb:00:00:03").unwrap().quality,
            CaptureQuality::Partial
        );

        // --- Durable boundary (§8.8 manifests/): persist + reload ---
        let root = std::env::temp_dir().join(format!(
            "wifikitty-sim-manifests-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let store = StateStore::new(&root);
        store.save_manifests(&manifest).expect("persist");
        let reloaded = store.load_manifests().expect("load").expect("saved");
        assert_eq!(reloaded.len(), manifest.len());

        // --- Consumer side: sidecars gate the upload queue (§8.3) ---
        let crackable_bssids: Vec<String> = reloaded
            .iter()
            .map(|e| e.sidecar(&format!("/captures/{}.pcap", e.bssid)))
            .filter(|s| s.crackable)
            .map(|s| s.bssid)
            .collect();
        assert_eq!(
            crackable_bssids,
            vec![
                "02:aa:bb:00:00:01".to_string(),
                "02:aa:bb:00:00:02".to_string()
            ],
            "partial-only captures are never uploaded"
        );

        // --- Crack-sync consumer + reward/pet ledger observer ---
        let mut bus = EventBus::new();
        let ledger = Arc::new(Mutex::new(RewardLedger::default()));
        let sink = ledger.clone();
        bus.subscribe(move |event: &EngineEvent| {
            sink.lock()
                .expect("ledger")
                .consume(event, DEMO_NOW_EPOCH_S)
        });
        let mut working = reloaded;
        for bssid in &crackable_bssids {
            let ap = aps
                .iter()
                .find(|a| &a.bssid == bssid)
                .expect("fake backend row");
            let cracked = ap.crackable;
            bus.publish(EngineEvent::CrackSync {
                bssid: bssid.clone(),
                cracked,
                backend: "potfile".into(),
            });
            if cracked && working.mark_cracked(bssid, DEMO_NOW_EPOCH_S + 1).is_ok() {
                bus.publish(EngineEvent::Reward {
                    bssid: bssid.clone(),
                    delta: XP_PER_CRACK,
                });
                bus.publish(EngineEvent::PetXp {
                    amount: XP_PER_CRACK,
                    reason: format!("handshake cracked: {}", ap.ssid),
                });
            }
        }
        // The client-less lab AP never reaches the crack backend at all.
        assert!(!bus.events().iter().any(
            |e| matches!(e, EngineEvent::CrackSync { bssid, .. } if bssid == "02:aa:bb:00:00:03")
        ));

        // --- Consumer-side transitions are durable (replay, not loss) ---
        store.save_manifests(&working).expect("re-persist");
        let final_state = store.load_manifests().expect("load").expect("saved");
        assert_eq!(final_state.count_state(ManifestState::Cracked), 2);
        assert_eq!(
            final_state.get("02:aa:bb:00:00:03").unwrap().state,
            ManifestState::Captured
        );

        // --- Reward/pet consumer agreement (both streams, no doubles) ---
        let ledger = ledger.lock().expect("ledger");
        assert_eq!(ledger.xp, 2 * XP_PER_CRACK);
        assert_eq!(ledger.composite_delta, 2 * XP_PER_CRACK);
        assert_eq!(ledger.cracks, 2);
        assert_eq!(ledger.kill_feed.len(), 2);
        drop(ledger);
        std::fs::remove_dir_all(&root).ok();
    }

    /// §8.3 wiring contract — prescan feedback loop: gate decision →
    /// lever → driver evidence → acceptance → blacklist strike → gate
    /// skip. The producer (driver) and consumer (gate/blacklist) are
    /// wired through the acceptance seam: unusable evidence strikes the
    /// BSS, a hot BSS is skipped before any lever is spent (fail closed),
    /// decay re-admits it, and verified material clears the record.
    #[test]
    fn prescan_blacklist_feedback_loop_wires_to_gate() {
        use crate::prescan::SkipReason;

        /// A driver whose one BSS yields unusable (empty) evidence — the
        /// real monitor driver hits this on collisions/weak signal; the
        /// seam contract is that acceptance rejects it and the blacklist
        /// reacts. Stimulus levers would fabricate nothing from it.
        struct NoSignalDriver;
        impl RadioDriver for NoSignalDriver {
            fn phase(&self) -> RadioPhase {
                RadioPhase::Monitor
            }
            fn set_phase(&mut self, _phase: RadioPhase) {}
            fn scan(&mut self) -> Result<Vec<BssInfo>, RadioError> {
                Ok(vec![BssInfo {
                    bssid: "02:cc:cc:00:00:09".into(),
                    ssid: "quiet".into(),
                    channel: 6,
                    pmf: false,
                    clients: 2,
                }])
            }
            fn apply_lever(
                &mut self,
                _lever: Lever,
                bssid: &str,
            ) -> Result<CaptureEvidence, RadioError> {
                Ok(CaptureEvidence {
                    bssid: bssid.into(),
                    ..CaptureEvidence::default()
                })
            }
        }

        let mut driver = NoSignalDriver;
        let mut blacklist = Blacklist::default();
        let now = DEMO_NOW_EPOCH_S;
        let bss = driver.scan().expect("scan").remove(0);

        // Sweep 1: gate admits the cold BSS with the PMF-aware lever;
        // unusable evidence is rejected at acceptance and strikes it.
        assert_eq!(
            prescan_gate(&bss, &blacklist, now),
            GateDecision::Capture {
                lever: Lever::QuietAssoc
            },
            "clients + no PMF -> quiet-assoc stimulus lever"
        );
        let ev = driver
            .apply_lever(Lever::QuietAssoc, &bss.bssid)
            .expect("lever");
        assert!(accept_capture(&ev).is_none(), "empty evidence is rejected");
        blacklist.note_failure(&bss.bssid, now);
        assert!(
            matches!(
                prescan_gate(&bss, &blacklist, now),
                GateDecision::Capture { .. }
            ),
            "one strike is below the skip threshold"
        );

        // Sweep 2: the second strike makes it hot — the gate skips before
        // any lever is spent (fail closed, §8.3).
        blacklist.note_failure(&bss.bssid, now);
        assert_eq!(
            prescan_gate(&bss, &blacklist, now),
            GateDecision::Skip {
                reason: SkipReason::Blacklisted
            }
        );

        // Decay re-admits: no permanent grudges (§8.3 decaying blacklist).
        assert!(matches!(
            prescan_gate(&bss, &blacklist, now + 2 * 900),
            GateDecision::Capture { .. }
        ));

        // A verified capture clears the record immediately (recovery).
        blacklist.note_failure(&bss.bssid, now);
        blacklist.note_success(&bss.bssid);
        assert!(matches!(
            prescan_gate(&bss, &blacklist, now),
            GateDecision::Capture { .. }
        ));
    }
}
