//! Per-target manifests: captured → submitted → cracked (ADR-0004).
//!
//! Append-only JSONL, deduped by BSSID, persisted across reboots
//! (wifi-sapper manifest + cyd_loki NVS-persistence precedent). The
//! manifest is the durable record the crack-sync backends and the reward
//! loop consume — sync loss becomes replay, not data loss.
//!
//! Captures are graded for crackability **at capture time** (§8.3): every
//! verified entry carries a [`CaptureSidecar`] (hashcat-22000 metadata)
//! so the crack loop never re-parses pcaps (pwn-companion pattern), and
//! partial-only captures are marked uncrackable — they are never uploaded.

use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// hashcat mode for verified WPA capture material (§8.3): 22000 =
/// WPA-PBKDF2-PMKID+EAPOL. Sidecars carry this so the crack loop is a
/// pure metadata consumer — no pcap re-parsing, ever.
pub const HASHCAT_MODE_WPA: u16 = 22000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureQuality {
    Partial,
    Pmkid,
    Eapol,
}

fn quality_rank(q: CaptureQuality) -> u8 {
    match q {
        CaptureQuality::Partial => 0,
        CaptureQuality::Pmkid => 1,
        CaptureQuality::Eapol => 2,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestState {
    Captured,
    Submitted,
    Cracked,
    /// A cracked row back in flight for re-capture (§8.5 reverify,
    /// wifi-sapper rotated-PSK pattern): the stored PSK stays on the row
    /// as the rotation baseline until a fresh crack replaces it. Unlike
    /// [`ManifestState::Submitted`] (crack-sync's queue), reverify rows
    /// are re-levered by the capture loop — skip-captured never hides
    /// them. Additive variant: pre-M2 JSONL lines stay loadable.
    Reverify,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub bssid: String,
    pub ssid: String,
    pub channel: u16,
    pub pmf: bool,
    pub quality: CaptureQuality,
    pub state: ManifestState,
    pub first_seen_epoch_s: u64,
    pub updated_epoch_s: u64,
    /// The confirmed PSK once a crack-sync backend has cracked this
    /// target (§8.5; pwnagotchi `show_pwd`/crackedpwd precedent).
    /// Sensitive — §8.8 hygiene rules apply and the audit path redacts
    /// it. `serde(default)` keeps pre-M2 JSONL lines loadable.
    #[serde(default)]
    pub psk: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureOutcome {
    New,
    /// BSSID already present; quality may have been upgraded.
    Duplicate,
}

/// Crack-loop metadata written alongside a capture (§8.3 sidecar): quality,
/// hashcat mode, and the upload decision, frozen at capture time. The
/// crack-sync backends and the reward loop read sidecars — the pcap is
/// only ever opened by hashcat itself.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CaptureSidecar {
    pub bssid: String,
    pub ssid: String,
    pub channel: u16,
    pub pmf: bool,
    pub quality: CaptureQuality,
    /// Always [`HASHCAT_MODE_WPA`] for verified material (22000).
    pub hashcat_mode: u16,
    /// Verified crackable material only (PMKID or full EAPOL): partial
    /// captures are recorded but **never uploaded** — no false-positive
    /// crack attempts, no wasted upload window (§8.3).
    pub crackable: bool,
    pub pcap_path: String,
}

impl ManifestEntry {
    /// The sidecar for this entry's capture file. Grading is frozen here:
    /// `crackable` iff the verified acceptance produced PMKID or EAPOL
    /// material ([`crate::radio::accept_capture`] is the only producer of
    /// manifest rows, so the manifest never sees unverified captures).
    pub fn sidecar(&self, pcap_path: &str) -> CaptureSidecar {
        CaptureSidecar {
            bssid: self.bssid.clone(),
            ssid: self.ssid.clone(),
            channel: self.channel,
            pmf: self.pmf,
            quality: self.quality,
            hashcat_mode: HASHCAT_MODE_WPA,
            crackable: matches!(self.quality, CaptureQuality::Pmkid | CaptureQuality::Eapol),
            pcap_path: pcap_path.to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ManifestStore {
    entries: Vec<ManifestEntry>,
}

impl ManifestStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, ManifestEntry> {
        self.entries.iter()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, bssid: &str) -> Option<&ManifestEntry> {
        self.entries.iter().find(|e| e.bssid == bssid)
    }

    pub fn count_state(&self, state: ManifestState) -> usize {
        self.entries.iter().filter(|e| e.state == state).count()
    }

    /// Record a capture, deduped by BSSID. Re-capturing a known BSSID never
    /// duplicates the row; a better capture quality upgrades it in place.
    pub fn record_capture(
        &mut self,
        bssid: &str,
        ssid: &str,
        channel: u16,
        pmf: bool,
        quality: CaptureQuality,
        now_epoch_s: u64,
    ) -> CaptureOutcome {
        if let Some(existing) = self.entries.iter_mut().find(|e| e.bssid == bssid) {
            if quality_rank(quality) > quality_rank(existing.quality) {
                existing.quality = quality;
            }
            existing.updated_epoch_s = now_epoch_s;
            return CaptureOutcome::Duplicate;
        }
        self.entries.push(ManifestEntry {
            bssid: bssid.to_string(),
            ssid: ssid.to_string(),
            channel,
            pmf,
            quality,
            state: ManifestState::Captured,
            first_seen_epoch_s: now_epoch_s,
            updated_epoch_s: now_epoch_s,
            psk: None,
        });
        CaptureOutcome::New
    }

    fn transition(
        &mut self,
        bssid: &str,
        to: ManifestState,
        now_epoch_s: u64,
    ) -> Result<(), String> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.bssid == bssid)
            .ok_or_else(|| format!("unknown bssid {bssid}"))?;
        let ok = matches!(
            (entry.state, to),
            (ManifestState::Captured, ManifestState::Submitted)
                | (ManifestState::Submitted, ManifestState::Cracked)
                | (ManifestState::Captured, ManifestState::Cracked)
                // Reverify rows re-enter the crack pipeline after a fresh
                // capture (§8.5): Reverify -> Submitted -> Cracked.
                | (ManifestState::Reverify, ManifestState::Submitted)
        );
        if !ok {
            return Err(format!(
                "invalid transition {:?} -> {:?} for {bssid}",
                entry.state, to
            ));
        }
        entry.state = to;
        entry.updated_epoch_s = now_epoch_s;
        Ok(())
    }

    pub fn mark_submitted(&mut self, bssid: &str, now_epoch_s: u64) -> Result<(), String> {
        self.transition(bssid, ManifestState::Submitted, now_epoch_s)
    }

    pub fn mark_cracked(&mut self, bssid: &str, now_epoch_s: u64) -> Result<(), String> {
        self.transition(bssid, ManifestState::Cracked, now_epoch_s)
    }

    /// Record the confirmed PSK for a cracked target (a crack-sync
    /// backend's output, §8.5). Valid only on Cracked rows — the PSK is
    /// the crack *result*, and only a confirmed crack produces one.
    pub fn set_psk(&mut self, bssid: &str, psk: &str) -> Result<(), String> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.bssid == bssid)
            .ok_or_else(|| format!("unknown bssid {bssid}"))?;
        if entry.state != ManifestState::Cracked {
            return Err(format!(
                "psk requires a cracked row, {bssid} is {:?}",
                entry.state
            ));
        }
        entry.psk = Some(psk.to_string());
        Ok(())
    }

    /// Reverify (§8.5, wifi-sapper rotated-PSK pattern): a cracked row
    /// goes back in flight so a fresh capture can be re-cracked — the
    /// returned PSK is the stored baseline for rotation detection. Only
    /// Cracked rows reverify; the PSK stays on the row until a new crack
    /// replaces it.
    pub fn begin_reverify(
        &mut self,
        bssid: &str,
        now_epoch_s: u64,
    ) -> Result<Option<String>, String> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.bssid == bssid)
            .ok_or_else(|| format!("unknown bssid {bssid}"))?;
        if entry.state != ManifestState::Cracked {
            return Err(format!(
                "reverify requires a cracked row, {bssid} is {:?}",
                entry.state
            ));
        }
        let old_psk = entry.psk.clone();
        entry.state = ManifestState::Reverify;
        entry.updated_epoch_s = now_epoch_s;
        Ok(old_psk)
    }

    /// A reverify whose fresh capture failed verification: restore the
    /// row to Cracked with its stored PSK intact — fail closed, a known
    /// crack is never lost to one bad capture (§8.5).
    pub fn reverify_restore(&mut self, bssid: &str, now_epoch_s: u64) -> Result<(), String> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.bssid == bssid)
            .ok_or_else(|| format!("unknown bssid {bssid}"))?;
        if entry.state != ManifestState::Reverify {
            return Err(format!(
                "restore requires a reverify row, {bssid} is {:?}",
                entry.state
            ));
        }
        entry.state = ManifestState::Cracked;
        entry.updated_epoch_s = now_epoch_s;
        Ok(())
    }

    /// Serialize as JSONL (one entry per line) for durable persistence.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for e in &self.entries {
            // Serialize never fails for this plain data shape.
            out.push_str(&serde_json::to_string(e).expect("manifest entry serialization"));
            out.push('\n');
        }
        out
    }

    /// Parse JSONL; blank lines are skipped, malformed lines are errors.
    pub fn from_jsonl(text: &str) -> Result<Self, String> {
        let mut store = ManifestStore::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let entry: ManifestEntry =
                serde_json::from_str(line).map_err(|e| format!("line {}: {e}", i + 1))?;
            if store.get(&entry.bssid).is_some() {
                return Err(format!("line {}: duplicate bssid {}", i + 1, entry.bssid));
            }
            store.entries.push(entry);
        }
        Ok(store)
    }

    /// Append the full store as JSONL to a writer (crash-safe enough for
    /// M0: manifests are small and rewritten atomically by callers later).
    pub fn append_to<W: Write>(&self, mut w: W) -> Result<(), String> {
        w.write_all(self.to_jsonl().as_bytes())
            .map_err(|e| e.to_string())
    }

    /// Durable persistence (§8.8 `manifests/`): write the whole store as
    /// per-target JSONL. Parent directories are created. Owner-only on
    /// disk (§8.6 hygiene, m5 secrets audit): a confirmed crack stores its
    /// PSK on the row (rotation-detection baseline), so the manifest can
    /// carry a secret — file 0600, directory 0700.
    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("manifests dir: {e}"))?;
        }
        std::fs::write(path, self.to_jsonl()).map_err(|e| format!("manifest write: {e}"))?;
        crate::state_store::make_private(path).map_err(|e| format!("manifest permissions: {e}"))?;
        Ok(())
    }

    /// Load a durable manifest. `Ok(None)` = first boot (no file);
    /// `Err` = malformed JSONL (fail closed: the crack loop replays
    /// submissions instead of trusting a corrupt record).
    pub fn load_from_path(path: &Path) -> Result<Option<Self>, String> {
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("manifest read: {e}"))?;
        Ok(Some(Self::from_jsonl(&text)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const B1: &str = "02:00:00:00:00:01";

    #[test]
    fn record_dedupes_and_upgrades_quality() {
        let mut s = ManifestStore::new();
        assert_eq!(
            s.record_capture(B1, "home", 6, false, CaptureQuality::Pmkid, 100),
            CaptureOutcome::New
        );
        assert_eq!(
            s.record_capture(B1, "home", 6, false, CaptureQuality::Partial, 200),
            CaptureOutcome::Duplicate
        );
        assert_eq!(s.len(), 1);
        assert_eq!(s.get(B1).unwrap().quality, CaptureQuality::Pmkid);
        assert_eq!(
            s.record_capture(B1, "home", 6, false, CaptureQuality::Eapol, 300),
            CaptureOutcome::Duplicate
        );
        assert_eq!(s.get(B1).unwrap().quality, CaptureQuality::Eapol);
        assert_eq!(s.get(B1).unwrap().updated_epoch_s, 300);
    }

    #[test]
    fn state_machine_enforced() {
        let mut s = ManifestStore::new();
        s.record_capture(B1, "home", 6, false, CaptureQuality::Eapol, 100);
        // Cracked directly from Captured is allowed (potfile may answer
        // before submission bookkeeping happens).
        assert!(s.mark_cracked(B1, 200).is_ok());
        // Cracked is terminal.
        assert!(s.mark_submitted(B1, 300).is_err());
        let mut s2 = ManifestStore::new();
        s2.record_capture(B1, "home", 6, false, CaptureQuality::Eapol, 100);
        assert!(s2.mark_submitted(B1, 150).is_ok());
        assert_eq!(s2.get(B1).unwrap().state, ManifestState::Submitted);
        assert!(s2.mark_cracked(B1, 200).is_ok());
        assert_eq!(s2.count_state(ManifestState::Cracked), 1);
        assert!(s2.mark_cracked("02:00:00:00:00:ff", 200).is_err());
    }

    #[test]
    fn jsonl_roundtrip() {
        let mut s = ManifestStore::new();
        s.record_capture(B1, "home", 6, false, CaptureQuality::Eapol, 100);
        s.record_capture(
            "02:00:00:00:00:02",
            "cafe",
            11,
            true,
            CaptureQuality::Pmkid,
            150,
        );
        s.mark_submitted(B1, 200)
            .expect("captured -> submitted is valid");
        let text = s.to_jsonl();
        let parsed = ManifestStore::from_jsonl(&text).expect("roundtrip");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.get(B1).unwrap().state, ManifestState::Submitted);
        assert!(parsed.get("02:00:00:00:00:02").unwrap().pmf);
        // Malformed input rejected.
        assert!(ManifestStore::from_jsonl("{not json}\n").is_err());
        // Duplicate bssid rejected.
        let line = text.lines().next().expect("first entry");
        let dup = format!("{line}\n{line}\n");
        assert!(ManifestStore::from_jsonl(&dup).is_err());
    }

    /// §8.3 sidecar contract: crackability is graded at capture time and
    /// frozen into metadata — the crack loop consumes sidecars, never
    /// pcaps, and partial captures are never uploadable.
    #[test]
    fn sidecar_freezes_crackability_grading() {
        let mut s = ManifestStore::new();
        s.record_capture(B1, "home", 6, false, CaptureQuality::Eapol, 100);
        s.record_capture(
            "02:00:00:00:00:02",
            "cafe",
            11,
            true,
            CaptureQuality::Pmkid,
            101,
        );
        s.record_capture(
            "02:00:00:00:00:03",
            "lab",
            1,
            false,
            CaptureQuality::Partial,
            102,
        );
        let verified = s.get(B1).unwrap().sidecar("/captures/home.pcap");
        assert!(verified.crackable);
        assert_eq!(verified.hashcat_mode, HASHCAT_MODE_WPA);
        assert_eq!(verified.hashcat_mode, 22000);
        let pmkid = s
            .get("02:00:00:00:00:02")
            .unwrap()
            .sidecar("/captures/cafe.pcap");
        assert!(pmkid.crackable);
        // Partial-only material is recorded but never uploaded.
        let partial = s
            .get("02:00:00:00:00:03")
            .unwrap()
            .sidecar("/captures/lab.pcap");
        assert!(!partial.crackable);
        assert_eq!(partial.quality, CaptureQuality::Partial);
        // Sidecars serialize as the metadata contract consumers read.
        let json = serde_json::to_value(&verified).expect("serialize");
        assert_eq!(json["quality"], "eapol");
        assert_eq!(json["hashcat_mode"], 22000);
        assert_eq!(json["crackable"], true);
        assert_eq!(json["pcap_path"], "/captures/home.pcap");
    }

    /// §8.5 crack-result contract: the confirmed PSK rides the durable
    /// manifest (crackedpwd parity), only on Cracked rows, and pre-M2
    /// JSONL lines without the field still load (schema evolves additively).
    #[test]
    fn cracked_psk_persists_and_old_lines_stay_loadable() {
        let mut s = ManifestStore::new();
        s.record_capture(B1, "home", 6, false, CaptureQuality::Eapol, 100);
        s.mark_submitted(B1, 200).expect("captured -> submitted");
        // PSK requires a confirmed crack — never on Submitted rows.
        assert!(s.set_psk(B1, "hunter2").is_err());
        s.mark_cracked(B1, 300).expect("submitted -> cracked");
        assert!(s.set_psk(B1, "hunter2").is_ok());
        assert_eq!(s.get(B1).unwrap().psk.as_deref(), Some("hunter2"));

        let text = s.to_jsonl();
        let parsed = ManifestStore::from_jsonl(&text).expect("roundtrip");
        assert_eq!(parsed.get(B1).unwrap().psk.as_deref(), Some("hunter2"));

        // Pre-M2 line (no psk field) loads with psk = None — additive
        // schema change, replay stays safe.
        let legacy = "{\"bssid\":\"02:00:00:00:00:09\",\"ssid\":\"old\",\"channel\":1,\"pmf\":false,\"quality\":\"eapol\",\"state\":\"cracked\",\"first_seen_epoch_s\":1,\"updated_epoch_s\":2}\n";
        let loaded = ManifestStore::from_jsonl(legacy).expect("legacy line loads");
        assert_eq!(loaded.get("02:00:00:00:00:09").unwrap().psk, None);
    }

    /// §8.5 reverify transitions: a Cracked row goes back in flight
    /// (returning the stored PSK baseline), a new crack replaces the PSK
    /// (the rotation path), and a failed reverify restores the crack with
    /// its PSK intact — fail closed, never lose a known crack.
    #[test]
    fn reverify_roundtrip_keeps_crack_fail_closed() {
        let mut s = ManifestStore::new();
        s.record_capture(B1, "home", 6, false, CaptureQuality::Eapol, 100);
        s.mark_submitted(B1, 200).expect("captured -> submitted");
        s.mark_cracked(B1, 300).expect("submitted -> cracked");
        s.set_psk(B1, "old-pw").expect("psk on cracked row");
        // Only cracked rows reverify.
        let mut s2 = ManifestStore::new();
        s2.record_capture(B1, "home", 6, false, CaptureQuality::Eapol, 100);
        assert!(s2.begin_reverify(B1, 400).is_err());
        // Reverify: the row goes to the Reverify state, baseline PSK returned.
        assert_eq!(
            s.begin_reverify(B1, 400)
                .expect("cracked -> reverify")
                .as_deref(),
            Some("old-pw")
        );
        assert_eq!(s.get(B1).unwrap().state, ManifestState::Reverify);
        assert_eq!(
            s.get(B1).unwrap().psk.as_deref(),
            Some("old-pw"),
            "baseline rides the row until a new crack replaces it"
        );
        // The rotation path: re-capture re-enters the pipeline
        // (Reverify -> Submitted -> Cracked) and a new crack replaces the
        // stored PSK.
        s.mark_submitted(B1, 450).expect("reverify -> submitted");
        assert!(s.mark_cracked(B1, 500).is_ok());
        s.set_psk(B1, "new-pw").expect("psk on cracked row");
        assert_eq!(s.get(B1).unwrap().psk.as_deref(), Some("new-pw"));
        // Failed reverify: restore the crack, PSK intact.
        let mut s3 = ManifestStore::new();
        s3.record_capture(B1, "home", 6, false, CaptureQuality::Eapol, 100);
        s3.mark_submitted(B1, 200).expect("captured -> submitted");
        s3.mark_cracked(B1, 300).expect("submitted -> cracked");
        s3.set_psk(B1, "old-pw").expect("psk");
        s3.begin_reverify(B1, 400).expect("reverify");
        s3.reverify_restore(B1, 450).expect("restore");
        assert_eq!(s3.get(B1).unwrap().state, ManifestState::Cracked);
        assert_eq!(s3.get(B1).unwrap().psk.as_deref(), Some("old-pw"));
        // Restore only applies to reverify rows.
        assert!(s3.reverify_restore(B1, 500).is_err());
    }

    /// §8.8 durable-manifest contract: states + grading survive the
    /// on-disk round-trip (replay, not data loss); first boot is `None`;
    /// a corrupt file fails closed.
    #[test]
    fn durable_manifest_roundtrip_and_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "wifikitty-manifest-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let path = dir.join("manifests").join("manifests.jsonl");
        // First boot: no file, no crash.
        assert_eq!(
            ManifestStore::load_from_path(&path).expect("first boot"),
            None
        );

        let mut s = ManifestStore::new();
        s.record_capture(B1, "home", 6, false, CaptureQuality::Eapol, 100);
        s.record_capture(
            "02:00:00:00:00:02",
            "cafe",
            11,
            true,
            CaptureQuality::Pmkid,
            101,
        );
        s.mark_submitted(B1, 200).expect("captured -> submitted");
        s.mark_cracked(B1, 300).expect("submitted -> cracked");
        s.save_to_path(&path).expect("save");

        let loaded = ManifestStore::load_from_path(&path)
            .expect("load")
            .expect("file exists");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.get(B1).unwrap().state, ManifestState::Cracked);
        assert_eq!(loaded.get(B1).unwrap().quality, CaptureQuality::Eapol);
        assert_eq!(
            loaded.get("02:00:00:00:00:02").unwrap().state,
            ManifestState::Captured
        );
        assert!(loaded.get("02:00:00:00:00:02").unwrap().pmf);
        assert_eq!(loaded.count_state(ManifestState::Cracked), 1);

        // Corrupt record → fail closed (crack-sync replays, never trusts).
        std::fs::write(&path, "{corrupt\n").expect("corrupt");
        assert!(ManifestStore::load_from_path(&path).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// §8.6/§8.8 secrets hygiene (m5 secrets audit): the manifest can
    /// carry a confirmed PSK (the rotation-detection baseline), so it is
    /// owner-only on disk — file 0600, directory 0700 — and the PSK
    /// survives the round-trip. Plaintext secrets never sit
    /// world-readable on a networked buttonless device.
    #[test]
    #[cfg(unix)]
    fn manifest_with_psk_is_owner_only() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!(
            "wifikitty-manifest-test-private-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("manifests").join("manifests.jsonl");
        let mut s = ManifestStore::new();
        s.record_capture(B1, "home", 6, false, CaptureQuality::Eapol, 100);
        s.mark_submitted(B1, 200).expect("submit");
        s.mark_cracked(B1, 300).expect("crack");
        s.set_psk(B1, "s3cret-psk").expect("psk");
        s.save_to_path(&path).expect("save");
        let file_mode = std::fs::metadata(&path).expect("meta").mode() & 0o777;
        let dir_mode = std::fs::metadata(dir.join("manifests"))
            .expect("meta")
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "manifest must be owner-only");
        assert_eq!(dir_mode, 0o700, "manifests dir must be owner-only");
        let loaded = ManifestStore::load_from_path(&path)
            .expect("load")
            .expect("exists");
        assert_eq!(
            loaded.get(B1).unwrap().psk.as_deref(),
            Some("s3cret-psk"),
            "the PSK round-trips"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
