//! Core state store (PROJECT_PLAN §8.1 `core/state_store`, §8.8 layout).
//!
//! Owns the durable engine spine on disk: the **versioned** engine state
//! (`state/engine_state.json` — arms snapshot, pause-reasons, counters) and
//! the **redacted audit ring** (`logs/audit.jsonl`, §8.6 secrets hygiene:
//! the logging path masks secret-like fields no matter what a producer
//! emits). Manifests, bandit state, genes, loot and the potfile have their
//! own stores ([`crate::manifest`], engine loot persistence, M2); this
//! module is the §8.8 `state/` + `logs/` seam every consumer reads.
//!
//! Fail-closed rules: an unknown state schema version is an error, never
//! silently interpreted; a missing state file is a first boot (`Ok(None)`),
//! never a crash.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::event_bus::EngineEvent;
use crate::manifest::ManifestStore;

/// Schema version of `state/engine_state.json`. Bump on incompatible
/// changes; loaders reject anything they don't know (§8.8 "versioned").
pub const ENGINE_STATE_VERSION: u32 = 1;

/// Schema version of `state/dispatch_state.json` (dispatch enforcement
/// bookkeeping). Bump on incompatible changes; loaders reject anything
/// they don't know (§8.8 "versioned").
pub const DISPATCH_STATE_VERSION: u32 = 1;

/// Schema version of `state/provision.json` (the §8.6 provisioning
/// book). Bump on incompatible changes; loaders reject anything they
/// don't know (§8.8 "versioned").
pub const PROVISION_STATE_VERSION: u32 = 1;

/// Default audit ring capacity (lines kept; oldest evicted).
pub const DEFAULT_AUDIT_CAP: usize = 10_000;

/// Versioned engine state snapshot (§8.8 `state/`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineState {
    /// Schema version — must equal [`ENGINE_STATE_VERSION`] to load.
    pub version: u32,
    /// Sorted snapshot of the armed lever/action arms (ADR-0002 config).
    pub arms: Vec<String>,
    /// Why the decider parked work (M4 duty cycling fills this in).
    pub pause_reason: Option<String>,
    /// Epoch seconds of the last persisted update (injected clock).
    pub updated_epoch_s: u64,
    /// Pet XP earned so far (observability; reward ledger is the source
    /// of truth for accrual — M2).
    pub xp: i32,
    /// Service credentials cracked so far.
    pub cracked_count: usize,
}

/// Keys whose values are masked in the audit log (§8.6: no plaintext
/// credentials on served surfaces or in logs). Matched case-insensitively
/// as substrings.
const SECRET_KEY_NEEDLES: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "passphrase",
    "private_key",
    "credential",
    "psk",
];

pub const REDACTED: &str = "***redacted***";

/// Recursive redaction of secret-like fields (defence in depth: events
/// shouldn't carry secrets, but the logging path must not leak them if one
/// ever does).
pub fn redact(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let lower = k.to_lowercase();
                if SECRET_KEY_NEEDLES.iter().any(|n| lower.contains(n)) {
                    out.insert(k.clone(), serde_json::Value::String(REDACTED.into()));
                } else {
                    out.insert(k.clone(), redact(v));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(redact).collect())
        }
        other => other.clone(),
    }
}

/// §8.8 secrets hygiene (m5 secrets audit): tighten a sensitive book to
/// owner-only — file 0600, parent directory 0700 — so plaintext
/// credentials (the potfile) and stored PSKs (manifests) never sit
/// world-readable on a networked buttonless device. Applied at every
/// sensitive write site; a no-op on non-unix platforms (the device
/// target is always unix).
pub fn make_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        if let Some(dir) = path.parent() {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// The §8.8 `state/` + `logs/` store rooted at a data directory
/// (`/var/lib/wifikitty` on device, any temp dir in tests).
#[derive(Debug, Clone)]
pub struct StateStore {
    root: PathBuf,
    audit_cap: usize,
}

impl StateStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            audit_cap: DEFAULT_AUDIT_CAP,
        }
    }

    /// Test/demo constructor with a small ring (eviction contract).
    pub fn with_audit_cap(root: impl Into<PathBuf>, audit_cap: usize) -> Self {
        Self {
            root: root.into(),
            audit_cap: audit_cap.max(1),
        }
    }

    pub fn state_path(&self) -> PathBuf {
        self.root.join("state").join("engine_state.json")
    }

    pub fn audit_path(&self) -> PathBuf {
        self.root.join("logs").join("audit.jsonl")
    }

    /// §8.8 `manifests/`: the per-target durable manifest record the
    /// crack-sync backends and reward loop consume.
    pub fn manifests_path(&self) -> PathBuf {
        self.root.join("manifests").join("manifests.jsonl")
    }

    /// Persist the manifest store under the §8.8 root.
    pub fn save_manifests(&self, store: &ManifestStore) -> Result<(), String> {
        store.save_to_path(&self.manifests_path())
    }

    /// Load the durable manifest (`Ok(None)` = first boot; `Err` =
    /// corrupt — fail closed, replay submissions instead of trusting it).
    pub fn load_manifests(&self) -> Result<Option<ManifestStore>, String> {
        ManifestStore::load_from_path(&self.manifests_path())
    }

    /// §8.8 `state/blacklist.json`: the decaying pre-scan blacklist
    /// (§8.3) persists across restarts — a reboot never forgets a hot
    /// target mid-decay (pwnagotchi-zero persistent-blacklist precedent).
    pub fn blacklist_path(&self) -> PathBuf {
        self.root.join("state").join("blacklist.json")
    }

    /// Persist the blacklist under the §8.8 root.
    pub fn save_blacklist(&self, blacklist: &crate::prescan::Blacklist) -> Result<(), String> {
        let path = self.blacklist_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("state dir: {e}"))?;
        }
        let json = serde_json::to_string_pretty(blacklist)
            .map_err(|e| format!("blacklist serialize: {e}"))?;
        std::fs::write(&path, json + "\n").map_err(|e| format!("blacklist write: {e}"))
    }

    /// Load the blacklist. `Ok(None)` = first boot (no file → empty
    /// blacklist); `Err` = corrupt JSON — fail closed rather than run
    /// with guessed strike history.
    pub fn load_blacklist(&self) -> Result<Option<crate::prescan::Blacklist>, String> {
        let path = self.blacklist_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("blacklist read: {e}"))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("blacklist parse: {e}"))
            .map(Some)
    }

    /// §8.8 `state/backoff.json`: the never-captured backoff record
    /// (§8.5) persists across restarts — a reboot never re-spams a
    /// cooled target (same durability contract as the blacklist).
    pub fn backoff_path(&self) -> PathBuf {
        self.root.join("state").join("backoff.json")
    }

    /// Persist the backoff policy under the §8.8 root.
    pub fn save_backoff(&self, backoff: &crate::targeting::BackoffPolicy) -> Result<(), String> {
        let path = self.backoff_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("state dir: {e}"))?;
        }
        let json =
            serde_json::to_string_pretty(backoff).map_err(|e| format!("backoff serialize: {e}"))?;
        std::fs::write(&path, json + "\n").map_err(|e| format!("backoff write: {e}"))
    }

    /// Load the backoff policy. `Ok(None)` = first boot (no file → empty
    /// policy); `Err` = corrupt JSON — fail closed rather than run with
    /// guessed failure history.
    pub fn load_backoff(&self) -> Result<Option<crate::targeting::BackoffPolicy>, String> {
        let path = self.backoff_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("backoff read: {e}"))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("backoff parse: {e}"))
            .map(Some)
    }

    /// §8.8 `state/pet_state.json`: the versioned pet state (mood +
    /// economy + hysteresis bookkeeping) persists across restarts — a
    /// reboot never loses the pet's mood history mid-hysteresis.
    pub fn pet_state_path(&self) -> PathBuf {
        self.root.join("state").join("pet_state.json")
    }

    /// Persist the pet state under the §8.8 root.
    pub fn save_pet_state(&self, state: &crate::pet::PetState) -> Result<(), String> {
        let path = self.pet_state_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("state dir: {e}"))?;
        }
        let json =
            serde_json::to_string_pretty(state).map_err(|e| format!("pet state serialize: {e}"))?;
        std::fs::write(&path, json + "\n").map_err(|e| format!("pet state write: {e}"))
    }

    /// Load the pet state. `Ok(None)` = first boot (no file); `Err` =
    /// corrupt JSON or unknown schema version — fail closed, never guess
    /// (§8.8 versioned).
    pub fn load_pet_state(&self) -> Result<Option<crate::pet::PetState>, String> {
        let path = self.pet_state_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("pet state read: {e}"))?;
        let state: crate::pet::PetState =
            serde_json::from_str(&raw).map_err(|e| format!("pet state parse: {e}"))?;
        if state.version != crate::pet::PET_STATE_VERSION {
            return Err(format!(
                "unsupported pet state version {} (expected {})",
                state.version,
                crate::pet::PET_STATE_VERSION
            ));
        }
        Ok(Some(state))
    }

    /// §8.8 `state/dispatch_state.json`: the versioned dispatch
    /// enforcement bookkeeping (rate windows, daily counts, per-target
    /// parent-gating successes, retry cooldowns). Durable across
    /// restarts: a reboot never resets a daily budget or short-circuits
    /// a cooldown on a buttonless device.
    pub fn dispatch_state_path(&self) -> PathBuf {
        self.root.join("state").join("dispatch_state.json")
    }

    /// Persist the dispatch enforcement bookkeeping under the §8.8 root
    /// (versioned wrapper: `{"version": N, "state": {...}}`).
    pub fn save_dispatch_state(
        &self,
        state: &crate::dispatch::DispatchState,
    ) -> Result<(), String> {
        let path = self.dispatch_state_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("state dir: {e}"))?;
        }
        let doc = serde_json::json!({
            "version": DISPATCH_STATE_VERSION,
            "state": state,
        });
        let json = serde_json::to_string_pretty(&doc)
            .map_err(|e| format!("dispatch state serialize: {e}"))?;
        std::fs::write(&path, json + "\n").map_err(|e| format!("dispatch state write: {e}"))
    }

    /// Load the dispatch enforcement bookkeeping. `Ok(None)` = first boot
    /// (no file → empty state, every gate at its baseline); `Err` =
    /// corrupt JSON or unknown schema version — fail closed, never guess
    /// (§8.8 versioned).
    pub fn load_dispatch_state(&self) -> Result<Option<crate::dispatch::DispatchState>, String> {
        let path = self.dispatch_state_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw =
            std::fs::read_to_string(&path).map_err(|e| format!("dispatch state read: {e}"))?;
        let doc: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("dispatch state parse: {e}"))?;
        let version = doc
            .get("version")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "dispatch state missing version".to_string())?;
        if version != u64::from(DISPATCH_STATE_VERSION) {
            return Err(format!(
                "unsupported dispatch state version {version} (expected {DISPATCH_STATE_VERSION})"
            ));
        }
        let inner = doc
            .get("state")
            .ok_or_else(|| "dispatch state missing state".to_string())?;
        serde_json::from_value(inner.clone())
            .map_err(|e| format!("dispatch state parse: {e}"))
            .map(Some)
    }

    /// §8.8 `state/provision.json`: the §8.6 provisioning book (saved
    /// wifi networks + credentials, crack-backend key, webhook URL,
    /// arm toggles, policy overrides). SENSITIVE — the §8.6/§11-item-7
    /// hygiene policy applies: owner-only (0600/0700) via
    /// [`make_private`] at every write.
    pub fn provision_path(&self) -> PathBuf {
        self.root.join("state").join("provision.json")
    }

    /// Persist the provisioning book under the §8.8 root (versioned
    /// wrapper `{"version": N, "config": {...}}` + owner-only: secrets
    /// at rest, m5 secrets-audit policy). Validation runs first — an
    /// invalid config never lands on disk.
    pub fn save_provision(&self, config: &crate::provision::ProvisionConfig) -> Result<(), String> {
        config.validate()?;
        let path = self.provision_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("state dir: {e}"))?;
        }
        let doc = serde_json::json!({
            "version": PROVISION_STATE_VERSION,
            "config": config,
        });
        let json =
            serde_json::to_string_pretty(&doc).map_err(|e| format!("provision serialize: {e}"))?;
        std::fs::write(&path, json + "\n").map_err(|e| format!("provision write: {e}"))?;
        make_private(&path).map_err(|e| format!("provision permissions: {e}"))?;
        Ok(())
    }

    /// Load the provisioning book. `Ok(None)` = first boot (no file →
    /// the §8.6 portal path); `Err` = corrupt JSON, unknown schema
    /// version, or a config failing §8.6 validation — fail closed,
    /// never guess (a hand-edited book is rejected loudly).
    pub fn load_provision(&self) -> Result<Option<crate::provision::ProvisionConfig>, String> {
        let path = self.provision_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("provision read: {e}"))?;
        let doc: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("provision parse: {e}"))?;
        let version = doc
            .get("version")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "provision missing version".to_string())?;
        if version != u64::from(PROVISION_STATE_VERSION) {
            return Err(format!(
                "unsupported provision version {version} (expected {PROVISION_STATE_VERSION})"
            ));
        }
        let inner = doc
            .get("config")
            .ok_or_else(|| "provision missing config".to_string())?;
        let config: crate::provision::ProvisionConfig =
            serde_json::from_value(inner.clone()).map_err(|e| format!("provision parse: {e}"))?;
        config
            .validate()
            .map_err(|e| format!("provision invalid: {e}"))?;
        Ok(Some(config))
    }

    /// §8.8 `bandit/`: L1 learning state (per-target Thompson proxy +
    /// per-strategy UCB + producing-strategy provenance).
    pub fn bandit_path(&self) -> PathBuf {
        self.root.join("bandit").join("bandit.json")
    }

    /// Persist the L1 bandit state under the §8.8 root.
    pub fn save_bandit(&self, bandit: &crate::bandit::BanditState) -> Result<(), String> {
        let path = self.bandit_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("bandit dir: {e}"))?;
        }
        let json =
            serde_json::to_string_pretty(bandit).map_err(|e| format!("bandit serialize: {e}"))?;
        std::fs::write(&path, json + "\n").map_err(|e| format!("bandit write: {e}"))
    }

    /// Load the L1 bandit state. `Ok(None)` = first boot; `Err` = corrupt
    /// JSON — fail closed rather than run with guessed learning history.
    pub fn load_bandit(&self) -> Result<Option<crate::bandit::BanditState>, String> {
        let path = self.bandit_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("bandit read: {e}"))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("bandit parse: {e}"))
            .map(Some)
    }

    /// §8.8 `genes/`: L2 gene store (JSONL — one gene per line).
    pub fn genes_path(&self) -> PathBuf {
        self.root.join("genes").join("genes.jsonl")
    }

    /// Persist the L2 gene store under the §8.8 root.
    pub fn save_genes(&self, genes: &crate::genes::GeneStore) -> Result<(), String> {
        let path = self.genes_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("genes dir: {e}"))?;
        }
        std::fs::write(&path, genes.to_jsonl()).map_err(|e| format!("genes write: {e}"))
    }

    /// Load the L2 gene store. `Ok(None)` = first boot; `Err` = a
    /// malformed line — fail closed (same contract as manifests).
    pub fn load_genes(&self) -> Result<Option<crate::genes::GeneStore>, String> {
        let path = self.genes_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("genes read: {e}"))?;
        crate::genes::GeneStore::from_jsonl(&raw)
            .map_err(|e| format!("genes parse: {e}"))
            .map(Some)
    }

    /// Persist the versioned engine state (§8.8 `state/`).
    pub fn save_state(&self, state: &EngineState) -> Result<(), String> {
        let path = self.state_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("state dir: {e}"))?;
        }
        let json =
            serde_json::to_string_pretty(state).map_err(|e| format!("state serialize: {e}"))?;
        std::fs::write(&path, json + "\n").map_err(|e| format!("state write: {e}"))
    }

    /// Load the versioned engine state. `Ok(None)` = first boot (no file);
    /// `Err` = corrupt JSON or unknown schema version — fail closed, never
    /// guess (§8.8 versioned).
    pub fn load_state(&self) -> Result<Option<EngineState>, String> {
        let path = self.state_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("state read: {e}"))?;
        let state: EngineState =
            serde_json::from_str(&raw).map_err(|e| format!("state parse: {e}"))?;
        if state.version != ENGINE_STATE_VERSION {
            return Err(format!(
                "unsupported engine state version {} (expected {})",
                state.version, ENGINE_STATE_VERSION
            ));
        }
        Ok(Some(state))
    }

    /// Append one event to the redacted audit ring (§8.8 `logs/`): oldest
    /// lines are evicted past the cap, every line is valid redacted JSONL.
    /// Per-event read-modify-write is fine at engine scale; batch writers
    /// can replace it without changing the file contract.
    pub fn audit(&self, event: &EngineEvent) -> Result<(), String> {
        let path = self.audit_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("logs dir: {e}"))?;
        }
        let mut lines: Vec<String> = if path.exists() {
            std::fs::read_to_string(&path)
                .map_err(|e| format!("audit read: {e}"))?
                .lines()
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect()
        } else {
            Vec::new()
        };
        let parsed: serde_json::Value =
            serde_json::from_str(&event.to_jsonl()).map_err(|e| format!("audit serialize: {e}"))?;
        lines.push(redact(&parsed).to_string());
        if lines.len() > self.audit_cap {
            let drain = lines.len() - self.audit_cap;
            lines.drain(..drain);
        }
        std::fs::write(&path, lines.join("\n") + "\n").map_err(|e| format!("audit write: {e}"))
    }

    /// The last `n` audit-ring lines, oldest first (the maintenance
    /// UI's tail view — §9-M5). Lines are redacted ON DISK (§8.6), so
    /// the tail is safe to serve as-is. A malformed line violates the
    /// ring's contract and fails closed (the UI shows an error, never
    /// a guessed log).
    pub fn audit_tail(&self, n: usize) -> Result<Vec<serde_json::Value>, String> {
        let path = self.audit_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("audit read: {e}"))?;
        let lines: Vec<&str> = raw.lines().filter(|l| !l.is_empty()).collect();
        let tail = if lines.len() > n {
            &lines[lines.len() - n..]
        } else {
            &lines[..]
        };
        tail.iter()
            .map(|l| serde_json::from_str(l).map_err(|e| format!("audit tail parse: {e}")))
            .collect()
    }

    /// Audit-ring line count (durable, post-eviction).
    pub fn audit_len(&self) -> Result<usize, String> {
        let path = self.audit_path();
        if !path.exists() {
            return Ok(0);
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("audit read: {e}"))?;
        Ok(raw.lines().filter(|l| !l.is_empty()).count())
    }
}

/// Helper for callers that hold a store path but not a store (engine
/// config carries the §8.8 root).
pub fn store_at(root: &Path) -> StateStore {
    StateStore::new(root.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wifikitty-state-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    fn sample_state() -> EngineState {
        EngineState {
            version: ENGINE_STATE_VERSION,
            arms: vec!["assoc".into(), "deauth".into(), "join_attack".into()],
            pause_reason: None,
            updated_epoch_s: 1_700_000_000,
            xp: 450,
            cracked_count: 3,
        }
    }

    /// §8.8 contract: versioned state round-trips exactly, and a missing
    /// file is a first boot, not an error.
    #[test]
    fn versioned_state_roundtrip_and_first_boot() {
        let root = temp_root("roundtrip");
        let store = StateStore::new(&root);
        // First boot: no state, no crash.
        assert_eq!(store.load_state().expect("first boot"), None);
        let state = sample_state();
        store.save_state(&state).expect("save");
        assert_eq!(store.load_state().expect("load").as_ref(), Some(&state));
        std::fs::remove_dir_all(&root).ok();
    }

    /// Fail-closed contract: an unknown schema version is rejected, never
    /// silently interpreted (§8.8 "versioned").
    #[test]
    fn unknown_state_version_rejected() {
        let root = temp_root("version");
        let store = StateStore::new(&root);
        let mut state = sample_state();
        state.version = ENGINE_STATE_VERSION + 99;
        store.save_state(&state).expect("save");
        let err = store
            .load_state()
            .expect_err("unknown version must fail closed");
        assert!(err.contains("unsupported engine state version"), "{err}");
        std::fs::remove_dir_all(&root).ok();
    }

    /// §8.8 pet-state contract: versioned round-trip (hysteresis
    /// bookkeeping intact), first boot `Ok(None)`, corrupt or unknown
    /// version fails closed — a reboot never runs on guessed mood state.
    #[test]
    fn pet_state_roundtrip_and_fail_closed() {
        use crate::pet::{Mood, PetState, PET_STATE_VERSION};
        let root = temp_root("pet-state");
        let store = StateStore::new(&root);
        assert_eq!(
            store.pet_state_path(),
            root.join("state").join("pet_state.json")
        );
        // First boot: no state, no crash.
        assert_eq!(store.load_pet_state().expect("first boot"), None);
        let state = PetState {
            mood: Mood::Excited,
            coins: 45,
            last_rewarding_epoch_s: Some(1_700_000_000),
            pending_mood: Some(Mood::Sleeping),
            pending_since_epoch_s: Some(1_700_000_030),
            ..PetState::default()
        };
        store.save_pet_state(&state).expect("save");
        assert_eq!(store.load_pet_state().expect("load").as_ref(), Some(&state));
        // Corrupt JSON fails closed.
        std::fs::write(store.pet_state_path(), "{not json").expect("corrupt");
        assert!(store.load_pet_state().is_err());
        // Unknown schema version fails closed (§8.8 "versioned").
        let mut future = state;
        future.version = PET_STATE_VERSION + 99;
        store.save_pet_state(&future).expect("save");
        let err = store.load_pet_state().expect_err("unknown version");
        assert!(err.contains("unsupported pet state version"), "{err}");
        std::fs::remove_dir_all(&root).ok();
    }

    /// §8.8 durability of the dispatch enforcement bookkeeping: the
    /// versioned `state/dispatch_state.json` round-trips every book
    /// (rate windows, daily counts, parent gating, cooldowns), first boot
    /// is clean, and corrupt/unknown-version files fail closed — a reboot
    /// never resets a daily budget or short-circuits a cooldown.
    #[test]
    fn dispatch_state_roundtrip_and_fail_closed() {
        let root = temp_root("dispatch-state");
        let store = StateStore::new(&root);
        assert_eq!(
            store.dispatch_state_path(),
            root.join("state").join("dispatch_state.json")
        );
        // First boot: no state, no crash.
        assert_eq!(store.load_dispatch_state().expect("first boot"), None);
        let mut state = crate::dispatch::DispatchState::default();
        let now = 1_700_000_000;
        state.note_success("attack.identify_services", "10.0.0.5", now);
        state.note_success("attack.identify_services", "", now);
        state.note_failure("attack.bruteforce_ssh", "10.0.0.5", now);
        store.save_dispatch_state(&state).expect("save");
        assert_eq!(
            store.load_dispatch_state().expect("load").as_ref(),
            Some(&state),
            "every book survives the §8.8 round-trip"
        );
        // Corrupt JSON fails closed.
        std::fs::write(store.dispatch_state_path(), "{not json").expect("corrupt");
        assert!(store.load_dispatch_state().is_err());
        // Unknown schema version fails closed (§8.8 "versioned").
        let future = serde_json::json!({
            "version": DISPATCH_STATE_VERSION + 99,
            "state": state,
        });
        std::fs::write(
            store.dispatch_state_path(),
            serde_json::to_string_pretty(&future).expect("future doc"),
        )
        .expect("write");
        let err = store.load_dispatch_state().expect_err("unknown version");
        assert!(err.contains("unsupported dispatch state version"), "{err}");
        std::fs::remove_dir_all(&root).ok();
    }

    /// §8.6/§8.8 provisioning-book durability + hygiene (m5-portal-ui):
    /// the versioned `state/provision.json` round-trips the full §8.6
    /// portal output (credentials, backend key, webhook, arms, preset,
    /// policy overrides), first boot is the portal path (`Ok(None)`),
    /// and corrupt / unknown-version / invalid configs fail closed —
    /// plus the §11-item-7 policy: the sensitive book is owner-only on
    /// disk (file 0600, dir 0700).
    #[test]
    fn provision_book_roundtrip_and_fail_closed() {
        let root = temp_root("provision-book");
        let store = StateStore::new(&root);
        assert_eq!(
            store.provision_path(),
            root.join("state").join("provision.json")
        );
        // First boot: no book → the §8.6 portal path, no crash.
        assert_eq!(store.load_provision().expect("first boot"), None);

        let config = crate::provision::ProvisionConfig {
            wifi: vec![
                crate::provision::SavedNetwork {
                    ssid: "mesh-home".into(),
                    credential: "pw-mesh-home".into(),
                    open: false,
                },
                crate::provision::SavedNetwork {
                    ssid: "cafe-guest".into(),
                    credential: String::new(),
                    open: true,
                },
            ],
            crack_backend_key: Some("wpa-sec-key".into()),
            webhook_url: Some("https://example.invalid/hook".into()),
            preset: Some(crate::provision::Preset::HomeLab),
            arms: crate::provision::Preset::HomeLab.arms(),
            reward_weights: None,
            pet_policy: None,
            comment_policy: None,
        };
        store.save_provision(&config).expect("save");
        assert_eq!(
            store.load_provision().expect("load").as_ref(),
            Some(&config),
            "the full §8.6 portal output round-trips"
        );
        // §11 item 7: the credential-bearing book is owner-only.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let file_mode = std::fs::metadata(store.provision_path())
                .expect("meta")
                .mode()
                & 0o777;
            let dir_mode = std::fs::metadata(root.join("state")).expect("meta").mode() & 0o777;
            assert_eq!(file_mode, 0o600, "provision book must be owner-only");
            assert_eq!(dir_mode, 0o700, "state dir must be owner-only");
        }
        // Corrupt JSON fails closed.
        std::fs::write(store.provision_path(), "{not json").expect("corrupt");
        assert!(store.load_provision().is_err());
        // Unknown schema version fails closed (§8.8 "versioned").
        let future = serde_json::json!({
            "version": PROVISION_STATE_VERSION + 99,
            "config": config,
        });
        std::fs::write(
            store.provision_path(),
            serde_json::to_string_pretty(&future).expect("future doc"),
        )
        .expect("write");
        let err = store.load_provision().expect_err("unknown version");
        assert!(err.contains("unsupported provision version"), "{err}");
        // A valid-version doc with an invalid config fails closed too
        // (hand-edited books are rejected loudly, never guessed): a
        // closed network with no credential is malformed (§8.6).
        let invalid = crate::provision::ProvisionConfig {
            wifi: vec![crate::provision::SavedNetwork {
                ssid: "closed".into(),
                credential: String::new(),
                open: false,
            }],
            ..Default::default()
        };
        let doc = serde_json::json!({
            "version": PROVISION_STATE_VERSION,
            "config": invalid,
        });
        std::fs::write(
            store.provision_path(),
            serde_json::to_string_pretty(&doc).expect("invalid doc"),
        )
        .expect("write");
        let err = store.load_provision().expect_err("invalid config");
        assert!(err.contains("provision invalid"), "{err}");
        std::fs::remove_dir_all(&root).ok();
    }

    /// §8.6 secrets hygiene: the logging path masks secret-like fields,
    /// recursively, and leaves everything else untouched.
    #[test]
    fn redaction_masks_secret_like_fields() {
        let value = serde_json::json!({
            "event": "provision",
            "wifi_password": "hunter2",
            "crack_backend": {"api_key": "sk-abc", "url": "https://crack.example"},
            "hosts": [{"psk": "s3cret", "ip": "10.0.0.52"}],
            "bssid": "02:aa:bb:00:00:01"
        });
        let out = redact(&value);
        assert_eq!(out["wifi_password"], REDACTED);
        assert_eq!(out["crack_backend"]["api_key"], REDACTED);
        assert_eq!(out["crack_backend"]["url"], "https://crack.example");
        assert_eq!(out["hosts"][0]["psk"], REDACTED);
        assert_eq!(out["hosts"][0]["ip"], "10.0.0.52");
        assert_eq!(out["bssid"], "02:aa:bb:00:00:01");
        // The serialized audit line carries no secret anywhere.
        let line = out.to_string();
        assert!(!line.contains("hunter2") && !line.contains("sk-abc") && !line.contains("s3cret"));
    }

    /// §8.8 root contract: the store places + round-trips the manifest
    /// under `manifests/`, alongside state/ and logs/.
    #[test]
    fn manifests_persist_under_the_data_root() {
        use crate::manifest::{CaptureQuality, ManifestState};
        let root = temp_root("manifests");
        let store = StateStore::new(&root);
        assert_eq!(
            store.manifests_path(),
            root.join("manifests").join("manifests.jsonl")
        );
        // First boot.
        assert_eq!(store.load_manifests().expect("first boot"), None);
        let mut manifests = crate::manifest::ManifestStore::new();
        manifests.record_capture(
            "02:aa:bb:00:00:01",
            "mesh-home",
            6,
            false,
            CaptureQuality::Eapol,
            1_700_000_000,
        );
        manifests
            .mark_submitted("02:aa:bb:00:00:01", 1_700_000_100)
            .expect("submit");
        store.save_manifests(&manifests).expect("save");
        // Also proves the §8.8 layout coexists: state + logs + manifests
        // + pet state.
        store.save_state(&sample_state()).expect("state");
        store
            .save_pet_state(&crate::pet::PetState::default())
            .expect("pet state");
        store.audit(&EngineEvent::Scan { aps: 1 }).expect("audit");
        let loaded = store.load_manifests().expect("load").expect("saved");
        assert_eq!(
            loaded.get("02:aa:bb:00:00:01").unwrap().state,
            ManifestState::Submitted
        );
        assert_eq!(
            loaded.get("02:aa:bb:00:00:01").unwrap().quality,
            CaptureQuality::Eapol
        );
        assert!(
            store.state_path().exists()
                && store.audit_path().exists()
                && store.pet_state_path().exists()
        );
        std::fs::remove_dir_all(&root).ok();
    }

    /// §8.8 audit-ring contract: durable JSONL, valid tagged events,
    /// bounded by the ring cap (oldest evicted).
    #[test]
    fn audit_ring_is_durable_bounded_jsonl() {
        let root = temp_root("ring");
        let store = StateStore::with_audit_cap(&root, 3);
        for i in 0..5 {
            store
                .audit(&EngineEvent::Scan { aps: i })
                .expect("audit append");
        }
        assert_eq!(store.audit_len().expect("len"), 3, "ring evicts oldest");
        let raw = std::fs::read_to_string(store.audit_path()).expect("read");
        let lines: Vec<serde_json::Value> = raw
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("valid JSONL"))
            .collect();
        // Oldest two evicted; surviving lines are the newest three.
        assert_eq!(lines[0]["aps"], 2);
        assert_eq!(lines[1]["aps"], 3);
        assert_eq!(lines[2]["aps"], 4);
        assert!(lines.iter().all(|v| v["event"] == "scan"));
        std::fs::remove_dir_all(&root).ok();
    }
}
