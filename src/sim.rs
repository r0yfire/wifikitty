//! Hardware-free simulation harness (PROJECT_PLAN.md §7 / §9-M0 exit demo).
//!
//! Fake APs, PMF-aware lever selection, verified fake captures, manifest
//! transitions, dispatch gating, and a fake cracker — the whole
//! capture/reward loop runs under `cargo test` and `cargo run -- sim` with
//! zero hardware. The parity hunt (§docs/bjorn-parity.md) additionally runs
//! the post-join network-attack pipeline: discover → identify → vuln-scan →
//! brute-force (port-conditioned) → exfil → loot, exercising every dispatch
//! gate. Later milestones extend the fakes (fake radio-driver backend per
//! ADR-0003); the contracts stay the same.

use serde::Serialize;

use crate::catalog::Catalog;
use crate::dispatch::{
    self, Arms, Decision, DispatchRequest, DispatchState, RetryPolicy, ScopePolicy,
};
use crate::manifest::{CaptureQuality, ManifestStore};

/// Fixed clock for deterministic demos and tests.
pub const DEMO_NOW_EPOCH_S: u64 = 1_700_000_000;

/// XP awarded per cracked target (cyd_loki `addServiceCracked` precedent:
/// cracks are the highest-XP event tier).
pub const XP_PER_CRACK: i32 = 100;

/// XP awarded per cracked network service credential — the post-join
/// attacking tier is the highest tier (docs/bjorn-parity.md §2).
pub const XP_PER_SERVICE_CRACK: i32 = 150;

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

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SimEvent {
    Scan {
        aps: usize,
    },
    SkippedNoClients {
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
    ManifestAppended {
        bssid: String,
    },
    Submitted {
        bssid: String,
    },
    CrackSync {
        bssid: String,
        cracked: bool,
    },
    Reward {
        bssid: String,
        delta: i32,
    },
    PetXp {
        amount: i32,
        reason: String,
    },
    // --- parity hunt (post-join network attack pipeline) ---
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
}

/// PMF-aware lever selection (ADR-0006): quiet association where possible,
/// CSA-lure where PMF/802.11w suppresses the usual tools.
pub fn pick_lever(ap: &FakeAp) -> &'static str {
    if ap.pmf {
        "csa_lure"
    } else {
        "quiet_assoc"
    }
}

/// Map a lever to its catalog action id.
pub fn lever_action(lever: &str) -> &'static str {
    match lever {
        "csa_lure" => "capture.deauth_csa",
        "quiet_assoc" => "capture.pmkid_quiet_assoc",
        _ => "capture.pmkid_quiet_assoc",
    }
}

/// Fake capture result: PMF targets yield PMKIDs via the CSA lure,
/// non-PMF targets yield full EAPOL handshakes via quiet association.
fn fake_capture_quality(ap: &FakeAp) -> CaptureQuality {
    if ap.pmf {
        CaptureQuality::Pmkid
    } else {
        CaptureQuality::Eapol
    }
}

/// Three simulated APs: an open-client home network, a PMF-protected cafe,
/// and an empty lab AP that the pre-scan client gate must skip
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
    pub events: Vec<SimEvent>,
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
    events: &mut Vec<SimEvent>,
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
            events.push(SimEvent::DispatchDenied {
                action: action_id.to_string(),
                reason,
            });
            false
        }
    }
}

/// Run one scripted hunt epoch end-to-end and return the event log +
/// resulting manifest. This is the M0 exit demo: catalog validates, the
/// whole capture → crack → reward loop runs, zero hardware.
pub fn run_scripted_hunt(catalog: &Catalog, aps: &[FakeAp]) -> SimOutput {
    let mut events = Vec::new();
    let mut manifest = ManifestStore::new();
    let mut state = DispatchState::default();
    let arms = demo_arms();
    let scope = ScopePolicy::default();
    let retry = RetryPolicy::default();
    let now = DEMO_NOW_EPOCH_S;

    events.push(SimEvent::Scan { aps: aps.len() });

    // --- L2 capture phase (monitor mode) ---
    for ap in aps {
        // Pre-scan client gate: skip APs with no observed clients.
        if ap.clients == 0 {
            events.push(SimEvent::SkippedNoClients {
                bssid: ap.bssid.clone(),
            });
            continue;
        }
        let lever = pick_lever(ap);
        events.push(SimEvent::LeverSelected {
            bssid: ap.bssid.clone(),
            lever,
        });
        let action = lever_action(lever);
        let ok = dispatch(
            catalog,
            &arms,
            &scope,
            &retry,
            &mut state,
            action,
            serde_json::json!({"bssid": ap.bssid, "channel": ap.channel}),
            now,
            None,
            &mut events,
        );
        if !ok {
            continue;
        }
        let quality = fake_capture_quality(ap);
        events.push(SimEvent::CaptureVerified {
            bssid: ap.bssid.clone(),
            quality: match quality {
                CaptureQuality::Pmkid => "pmkid",
                CaptureQuality::Eapol => "eapol",
                CaptureQuality::Partial => "partial",
            },
        });
        manifest.record_capture(&ap.bssid, &ap.ssid, ap.channel, ap.pmf, quality, now);
        events.push(SimEvent::ManifestAppended {
            bssid: ap.bssid.clone(),
        });
        if arms.is_armed("crack_upload") && manifest.mark_submitted(&ap.bssid, now).is_ok() {
            events.push(SimEvent::Submitted {
                bssid: ap.bssid.clone(),
            });
        }
    }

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
            &mut events,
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
            &mut events,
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
                &mut events,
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
                    &mut events,
                );
            }
        }
        let _ = first; // (host identity is synthetic in M0)
    }

    // --- Crack-sync phase: fake cracker answers, reward flows ---
    let mut total_xp = 0;
    // Snapshot targets first: `mark_cracked` needs `&mut manifest` while the
    // loop below reads from it.
    let snapshot: Vec<(String, String, bool)> = manifest
        .iter()
        .map(|e| {
            let ap = aps
                .iter()
                .find(|a| a.bssid == e.bssid)
                .expect("manifest entry came from aps");
            (e.bssid.clone(), e.ssid.clone(), ap.crackable)
        })
        .collect();
    for (bssid, ssid, cracked) in snapshot {
        events.push(SimEvent::CrackSync {
            bssid: bssid.clone(),
            cracked,
        });
        if cracked && manifest.mark_cracked(&bssid, now).is_ok() {
            events.push(SimEvent::Reward {
                bssid: bssid.clone(),
                delta: XP_PER_CRACK,
            });
            total_xp += XP_PER_CRACK;
            events.push(SimEvent::PetXp {
                amount: XP_PER_CRACK,
                reason: format!("handshake cracked: {ssid}"),
            });
        }
    }

    SimOutput {
        events,
        manifest,
        total_xp,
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

/// Parity-hunt arms: the join-attack toolkit plus the exfil arm (armed
/// here — the capture demo keeps it default-off to show the denial).
pub fn parity_arms() -> Arms {
    Arms::new(["join_attack", "exfil"].into_iter().map(String::from))
}

#[derive(Debug)]
pub struct ParityOutput {
    pub events: Vec<SimEvent>,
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
    let mut events = Vec::new();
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
             events: &mut Vec<SimEvent>|
     -> bool {
        dispatch(
            catalog, &arms, &scope, &retry, state, action, params, now, ports, events,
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
        &mut events,
    );

    // Discovery.
    if d(
        catalog,
        &mut state,
        "network.discover_hosts",
        serde_json::json!({"cidr": "10.0.0.0/24", "max_hosts": 64}),
        now,
        None,
        &mut events,
    ) {
        events.push(SimEvent::HostsDiscovered { hosts: hosts.len() });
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
            &mut events,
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
            &mut events,
        ) {
            events.push(SimEvent::VulnFindings {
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
        &mut events,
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
        &mut events,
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
        &mut events,
    ) {
        state.note_success("attack.bruteforce_ssh", &labbox.ip, now);
        cracked.push((labbox.ip.clone(), "ssh"));
        total_xp += XP_PER_SERVICE_CRACK;
        events.push(SimEvent::ServiceCracked {
            host: labbox.ip.clone(),
            service: "ssh",
        });
        events.push(SimEvent::PetXp {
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
            &mut events,
        ) {
            let bytes = 411u64;
            loot.push(("/loot/data_stolen/id_ed25519".to_string(), bytes));
            events.push(SimEvent::LootRecorded {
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
        &mut events,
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
        &mut events,
    );
    now += retry.failed_cooldown_s + 1;
    if d(
        catalog,
        &mut state,
        "attack.bruteforce_ftp",
        serde_json::json!({"host": nas.ip, "port": 21, "wordlist": "small"}),
        now,
        Some(&nas.open_ports),
        &mut events,
    ) {
        state.note_success("attack.bruteforce_ftp", &nas.ip, now);
        cracked.push((nas.ip.clone(), "ftp"));
        total_xp += XP_PER_SERVICE_CRACK;
        events.push(SimEvent::ServiceCracked {
            host: nas.ip.clone(),
            service: "ftp",
        });
        events.push(SimEvent::PetXp {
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
        &mut events,
    ) {
        state.note_success("attack.bruteforce_smb", &nas.ip, now);
        cracked.push((nas.ip.clone(), "smb"));
        total_xp += XP_PER_SERVICE_CRACK;
        events.push(SimEvent::ServiceCracked {
            host: nas.ip.clone(),
            service: "smb",
        });
        events.push(SimEvent::PetXp {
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
        &mut events,
    );
    state.note_failure("attack.bruteforce_telnet", &labbox.ip, now);

    ParityOutput {
        events,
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
            SimEvent::DispatchDenied { action, .. } => Some(action.as_str()),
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
            SimEvent::DispatchDenied { reason, .. } => Some(reason.clone()),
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
    use crate::manifest::ManifestState;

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

    #[test]
    fn demo_hunt_runs_end_to_end() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let out = run_demo(&catalog).expect("demo hunt");
        // 3 APs scanned; the empty one is skipped by the client gate.
        assert!(out
            .events
            .iter()
            .any(|e| matches!(e, SimEvent::SkippedNoClients { .. })));
        // Two captures, both cracked, reward flowed to the pet.
        assert_eq!(out.manifest.count_state(ManifestState::Cracked), 2);
        assert_eq!(out.total_xp, 2 * XP_PER_CRACK);
        assert!(out.events.iter().any(|e| matches!(
            e,
            SimEvent::Reward { delta, .. } if *delta == XP_PER_CRACK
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
            .any(|e| matches!(e, SimEvent::HostsDiscovered { hosts: 4 })));
        assert!(out
            .events
            .iter()
            .any(|e| matches!(e, SimEvent::LootRecorded { bytes, .. } if *bytes > 0)));
    }
}
