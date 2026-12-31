//! Radio-driver seam (PROJECT_PLAN §8.2/§8.3, ADR-0003/0006/0009).
//!
//! The contract between the engine and *any* radio: capture levers,
//! single-radio time-slicing phases, scan output, raw capture evidence, and
//! the verified-acceptance grading that stands between the radio and the
//! manifest (§8.3 "no false-positive XP"). Real hardware drivers implement
//! [`RadioDriver`] over a monitor interface under a watchdog; the sim
//! harness implements a scripted fake. Both sides of every seam are
//! contract-tested (PROJECT_PLAN §7): driver output → acceptance →
//! [`crate::manifest::ManifestStore`].

use std::fmt;

use crate::manifest::CaptureQuality;

/// Capture levers (ADR-0006). PMF-aware selection within monitor phases:
/// deauth-style bursts are suppressed on PMF BSSes in favour of
/// association-level elicitation (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lever {
    /// Receive-only channel dwell — never transmits (passive-first default).
    Passive,
    /// CSA-lure deauth burst: forces client reassociation to elicit a
    /// handshake (suppressed in favour of [`Lever::PmkidSolicit`] on PMF).
    CsaLure,
    /// QoS-Null stimulation: clients reassociate when the BSS looks busy;
    /// no deauth, PMF-safe.
    QosNull,
    /// PMKID solicitation via a minimal association request; client-free.
    PmkidSolicit,
    /// Quiet association with a hand-built minimal RSN IE (battery-friendly
    /// first pass on non-PMF targets).
    QuietAssoc,
}

impl Lever {
    /// Every lever, in §8.2 preference order (PMF-awareness is applied by
    /// [`select_lever`], not by this list).
    pub const ALL: [Lever; 5] = [
        Lever::Passive,
        Lever::CsaLure,
        Lever::QosNull,
        Lever::PmkidSolicit,
        Lever::QuietAssoc,
    ];

    /// Snake-case name used in events and logs.
    pub fn name(self) -> &'static str {
        match self {
            Lever::Passive => "passive",
            Lever::CsaLure => "csa_lure",
            Lever::QosNull => "qos_null",
            Lever::PmkidSolicit => "pmkid_solicit",
            Lever::QuietAssoc => "quiet_assoc",
        }
    }

    /// Parse a lever name (event/log → lever round-trip).
    pub fn from_name(name: &str) -> Option<Lever> {
        Lever::ALL.into_iter().find(|l| l.name() == name)
    }

    /// The catalog action id this lever dispatches through — every lever
    /// goes through the single validated dispatch path (ADR-0002/0007).
    pub fn action_id(self) -> &'static str {
        match self {
            Lever::Passive => "capture.passive",
            Lever::CsaLure => "capture.deauth_csa",
            Lever::QosNull => "capture.qos_null",
            Lever::PmkidSolicit => "capture.pmkid_solicit",
            Lever::QuietAssoc => "capture.pmkid_quiet_assoc",
        }
    }
}

impl fmt::Display for Lever {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// PMF-aware lever selection (§8.2) — the single source of truth for the
/// policy the sim harness and the real capture loop share: PMF targets get
/// the CSA-lure (deauth is suppressed by 802.11w on those BSSes), open
/// targets get the battery-friendly quiet association.
pub fn select_lever(pmf: bool) -> Lever {
    if pmf {
        Lever::CsaLure
    } else {
        Lever::QuietAssoc
    }
}

/// Single-radio time-slicing phases (§8.2): the one interface alternates
/// between a **monitor phase** (all L2 capture levers) and a **managed
/// phase** (join/attack pipeline, crack-sync, webhooks). The decider
/// schedules transitions with pause-reasons and duty cycling; capture
/// acceptance and manifests make brief gaps lossless.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioPhase {
    Monitor,
    Managed,
}

impl fmt::Display for RadioPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RadioPhase::Monitor => f.write_str("monitor"),
            RadioPhase::Managed => f.write_str("managed"),
        }
    }
}

/// One BSS observed by a scan (beacons / probe responses).
#[derive(Debug, Clone, PartialEq)]
pub struct BssInfo {
    pub bssid: String,
    pub ssid: String,
    pub channel: u16,
    /// 802.11w management frame protection (RNS capability) — drives
    /// [`select_lever`].
    pub pmf: bool,
    /// Clients observed on the BSS (drives the pre-scan client gate).
    pub clients: u32,
}

/// Raw driver output of one lever application (§8.3 capture pipeline).
/// Evidence, not verdicts: acceptance/grading is [`accept_capture`]'s job,
/// so a driver can never self-certify a capture.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CaptureEvidence {
    pub bssid: String,
    pub ssid: String,
    pub channel: u16,
    pub pmf: bool,
    /// EAPOL-M1 (ANonce) observed.
    pub eapol_m1: bool,
    /// EAPOL-M2 (SNonce + MIC) observed.
    pub eapol_m2: bool,
    /// Valid PMKIDs observed (RSN IE of an association response).
    pub pmkid_count: u32,
    /// Other usable 802.11 frames (beacons, probes, partial handshakes).
    pub partial_frames: u32,
}

/// Verified capture acceptance + grading (§8.3): EAPOL M1 **and** M2 →
/// [`CaptureQuality::Eapol`]; ≥1 valid PMKID → [`CaptureQuality::Pmkid`];
/// partial frames only → [`CaptureQuality::Partial`]; nothing usable →
/// `None` — the capture is **rejected** and never reaches the manifest,
/// so unverified material can never mint reward ("no false-positive XP").
pub fn accept_capture(ev: &CaptureEvidence) -> Option<CaptureQuality> {
    if ev.eapol_m1 && ev.eapol_m2 {
        Some(CaptureQuality::Eapol)
    } else if ev.pmkid_count > 0 {
        Some(CaptureQuality::Pmkid)
    } else if ev.partial_frames > 0 {
        Some(CaptureQuality::Partial)
    } else {
        None
    }
}

/// Fail-closed radio errors at the seam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RadioError {
    /// Capture work was attempted outside the monitor phase (§8.2
    /// time-slicing): the decider owns phase transitions, the driver never
    /// silently does the wrong thing.
    WrongPhase(RadioPhase),
    /// The target BSSID was not in the current scan view.
    UnknownBssid(String),
}

impl fmt::Display for RadioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RadioError::WrongPhase(phase) => {
                write!(f, "radio in {phase} phase: capture requires monitor phase")
            }
            RadioError::UnknownBssid(bssid) => write!(f, "unknown bssid {bssid}"),
        }
    }
}

impl std::error::Error for RadioError {}

/// The radio seam (ADR-0003): implemented by the scripted sim fake and,
/// from M1 on, by the real monitor-mode driver (watchdog-wrapped by the
/// caller). Pure and synchronous — host-testable by construction.
pub trait RadioDriver {
    /// Current phase of the time-sliced single radio.
    fn phase(&self) -> RadioPhase;

    /// Decider-side phase transition (duty cycling, pause-reasons).
    fn set_phase(&mut self, phase: RadioPhase);

    /// Scan the air: every BSS currently observed. Monitor-phase only.
    fn scan(&mut self) -> Result<Vec<BssInfo>, RadioError>;

    /// Apply one capture lever to a scanned BSS and return the raw
    /// evidence. Monitor-phase only; unknown BSSIDs fail closed.
    fn apply_lever(&mut self, lever: Lever, bssid: &str) -> Result<CaptureEvidence, RadioError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lever_policy_is_pmf_aware() {
        assert_eq!(select_lever(true), Lever::CsaLure);
        assert_eq!(select_lever(false), Lever::QuietAssoc);
    }

    #[test]
    fn lever_names_and_action_ids_round_trip() {
        for lever in Lever::ALL {
            assert_eq!(Lever::from_name(lever.name()), Some(lever));
            assert!(lever.action_id().starts_with("capture."));
        }
        assert_eq!(Lever::from_name("nope"), None);
    }

    #[test]
    fn acceptance_grades_verified_evidence() {
        // Full 4-way material beats everything.
        let eapol = CaptureEvidence {
            eapol_m1: true,
            eapol_m2: true,
            pmkid_count: 3,
            ..Default::default()
        };
        assert_eq!(accept_capture(&eapol), Some(CaptureQuality::Eapol));
        // A lone M1 is not a verified handshake (no false positives).
        let m1_only = CaptureEvidence {
            eapol_m1: true,
            partial_frames: 9,
            ..Default::default()
        };
        assert_eq!(accept_capture(&m1_only), Some(CaptureQuality::Partial));
        // PMKIDs grade below a full handshake.
        let pmkid = CaptureEvidence {
            pmkid_count: 1,
            ..Default::default()
        };
        assert_eq!(accept_capture(&pmkid), Some(CaptureQuality::Pmkid));
        // Background frames only → Partial, never XP-tier.
        let partial = CaptureEvidence {
            partial_frames: 2,
            ..Default::default()
        };
        assert_eq!(accept_capture(&partial), Some(CaptureQuality::Partial));
        // Nothing usable → rejected before the manifest.
        assert_eq!(accept_capture(&CaptureEvidence::default()), None);
    }
}
