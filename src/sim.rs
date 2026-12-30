//! Hardware-free simulation harness (PROJECT_PLAN.md §7 / §9-M0 exit demo).
//!
//! Fake APs, PMF-aware lever selection, verified fake captures, manifest
//! transitions, dispatch gating, and a fake cracker — the whole
//! hunt/reward loop runs under `cargo test` and `cargo run -- sim` with
//! zero hardware. Later milestones extend the fakes (fake radio-driver
//! backend per ADR-0003); the contracts stay the same.

use serde::Serialize;

use crate::catalog::Catalog;
use crate::dispatch::{self, Arms, Decision, DispatchRequest, DispatchState, ScopePolicy};
use crate::manifest::{CaptureQuality, ManifestStore};

/// Fixed clock for deterministic demos and tests.
pub const DEMO_NOW_EPOCH_S: u64 = 1_700_000_000;

/// XP awarded per cracked target (cyd_loki `addServiceCracked` precedent:
/// cracks are the highest-XP event tier).
pub const XP_PER_CRACK: i32 = 100;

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

fn dispatch(
    catalog: &Catalog,
    arms: &Arms,
    state: &mut DispatchState,
    action_id: &str,
    params: serde_json::Value,
    events: &mut Vec<SimEvent>,
) -> bool {
    let req = DispatchRequest {
        action_id,
        params: serde_json::from_value(params).expect("sim params are valid JSON"),
        ssid: None,
        rssi: None,
    };
    match dispatch::check(
        catalog,
        arms,
        &ScopePolicy::default(),
        state,
        req,
        DEMO_NOW_EPOCH_S,
        30,
        1_000,
    ) {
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
            &mut state,
            action,
            serde_json::json!({"bssid": ap.bssid, "channel": ap.channel}),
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
        // Gated child: denied until identify_services succeeds.
        dispatch(
            catalog,
            &arms,
            &mut state,
            "attack.bruteforce_ssh",
            serde_json::json!({"host": host, "port": 22, "wordlist": "small"}),
            &mut events,
        );
        if dispatch(
            catalog,
            &arms,
            &mut state,
            "attack.identify_services",
            serde_json::json!({"host": host}),
            &mut events,
        ) {
            state.note_success("attack.identify_services");
            if dispatch(
                catalog,
                &arms,
                &mut state,
                "attack.bruteforce_ssh",
                serde_json::json!({"host": host, "port": 22, "wordlist": "small"}),
                &mut events,
            ) {
                state.note_success("attack.bruteforce_ssh");
                // Exfil child: ungated now, but its arm (`exfil`) is
                // default-off in the demo — the denial is the point.
                dispatch(
                    catalog,
                    &arms,
                    &mut state,
                    "attack.exfil_file",
                    serde_json::json!({"path": "/tmp/loot.txt", "max_bytes": 1_048_576}),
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
}
