//! Per-target manifests: captured → submitted → cracked (ADR-0004).
//!
//! Append-only JSONL, deduped by BSSID, persisted across reboots
//! (wifi-sapper manifest + cyd_loki NVS-persistence precedent). The
//! manifest is the durable record the crack-sync backends and the reward
//! loop consume — sync loss becomes replay, not data loss.

use std::io::Write;

use serde::{Deserialize, Serialize};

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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureOutcome {
    New,
    /// BSSID already present; quality may have been upgraded.
    Duplicate,
}

#[derive(Debug, Clone, Default)]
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
}
