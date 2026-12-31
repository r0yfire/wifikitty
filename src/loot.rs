//! Loot taxonomy + armed exfil + report (PROJECT_PLAN §8.8 persistence
//! layout; Bjorn `data/output/{scan_results, crackedpwd, data_stolen,
//! vulnerabilities}` pattern — typed manifests instead of CSV).
//!
//! One data root, the §8.8 shape:
//!
//! ```text
//! <data_root>/
//! ├── loot/
//! │   ├── data_stolen/   stolen.jsonl + the byte blobs it references
//! │   ├── findings/      findings.jsonl (vuln assessment records)
//! │   └── reports/       report-<epoch>.json + latest.json
//! └── potfile/           crackedpwd.jsonl (SENSITIVE — hygiene rules
//!                        apply: this is the local cracked pool, like
//!                        potfile/ in §8.8; it never rides bus events)
//! ```
//!
//! Exfil execution is seam-shaped like the rest of the pipeline: the
//! remote file source is **injected** ([`ExfilSource`] — host tests run a
//! fake filesystem; the device binds real service fetches), the executor
//! enforces the `max_bytes` cap fail-closed, and every record is typed +
//! deterministic. Battery-aware retry lives here too: [`BatteryPolicy`]
//! scales the dispatch retry delays against the injected power state
//! (§9-M3 exit: "retry-delay respecting battery") — uncertainty and AC
//! power are never punished; low battery stretches delays; critical
//! battery pauses attacks entirely.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::dispatch::RetryPolicy;

/// Loot/taxonomy malfunction class — fail closed, never a guessed write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LootError {
    /// The filesystem refused the write (path, permissions, disk).
    Io(String),
    /// The source produced more than the cap — refuse rather than clip
    /// silently (the cap is a safety bound, not a suggestion).
    TooLarge { got: u64, cap: u64 },
    /// The injected source failed (host unreachable, file missing).
    Source(String),
}

impl fmt::Display for LootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LootError::Io(e) => write!(f, "loot store: {e}"),
            LootError::TooLarge { got, cap } => {
                write!(f, "exfil source produced {got} bytes > cap {cap}")
            }
            LootError::Source(e) => write!(f, "exfil source: {e}"),
        }
    }
}

impl std::error::Error for LootError {}

impl From<std::io::Error> for LootError {
    fn from(e: std::io::Error) -> Self {
        LootError::Io(e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Battery-aware retry (§9-M3 exit: "retry-delay respecting battery")
// ---------------------------------------------------------------------------

/// The injected power state. `Unknown` is the honest default — an
/// unmeasured battery is never punished (the device only reports what it
/// measures; fail-closed means *no invention*, not *pessimism*).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PowerState {
    #[serde(rename = "unknown")]
    Unknown,
    #[serde(rename = "ac")]
    OnAc,
    #[serde(rename = "battery")]
    Battery { pct: u8 },
}

/// Battery policy for retry delays: stretch (or pause) attacks when the
/// battery is low, never when on AC or unknown. Pure policy on the
/// injected power state + the dispatch [`RetryPolicy`] — the same
/// bookkeeping Bjorn's "battery" knobs drive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatteryPolicy {
    /// At or below this level, retry delays stretch by
    /// [`Self::low_multiplier`].
    #[serde(default = "default_low_pct")]
    pub low_pct: u8,
    /// At or below this level, attacks pause entirely.
    #[serde(default = "default_critical_pct")]
    pub critical_pct: u8,
    /// Delay multiplier at low battery.
    #[serde(default = "default_low_multiplier")]
    pub low_multiplier: u32,
}

fn default_low_pct() -> u8 {
    20
}
fn default_critical_pct() -> u8 {
    5
}
fn default_low_multiplier() -> u32 {
    2
}

impl Default for BatteryPolicy {
    fn default() -> Self {
        BatteryPolicy {
            low_pct: default_low_pct(),
            critical_pct: default_critical_pct(),
            low_multiplier: default_low_multiplier(),
        }
    }
}

impl BatteryPolicy {
    /// True when attacks may run at all (critical battery pauses them).
    pub fn attacks_allowed(&self, power: &PowerState) -> bool {
        match power {
            PowerState::Battery { pct } => *pct > self.critical_pct,
            // AC or unknown: never blocked (uncertainty is not scarcity).
            PowerState::OnAc | PowerState::Unknown => true,
        }
    }

    /// The retry policy in effect at `power`: low battery stretches the
    /// cooldowns (saturating, so a hostile multiplier can't wrap); AC /
    /// unknown / healthy battery pass the base policy through untouched.
    pub fn effective_retry(&self, base: &RetryPolicy, power: &PowerState) -> RetryPolicy {
        if !self.attacks_allowed(power) {
            // Critical: cooldowns stretch to "effectively paused" for the
            // epoch (the caller also skips the attack sweep entirely).
            return RetryPolicy {
                enabled: base.enabled,
                failed_cooldown_s: base.failed_cooldown_s.saturating_mul(u64::MAX / 2),
                success_cooldown_s: base
                    .success_cooldown_s
                    .map(|s| s.saturating_mul(u64::MAX / 2)),
            };
        }
        match power {
            PowerState::Battery { pct } if *pct <= self.low_pct => RetryPolicy {
                enabled: base.enabled,
                failed_cooldown_s: base
                    .failed_cooldown_s
                    .saturating_mul(self.low_multiplier.max(1) as u64),
                success_cooldown_s: base
                    .success_cooldown_s
                    .map(|s| s.saturating_mul(self.low_multiplier.max(1) as u64)),
            },
            _ => base.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Exfil execution (armed; the file source is injected)
// ---------------------------------------------------------------------------

/// The injected remote-file source — the exfil side of the service
/// connector seam. Host tests run a fake filesystem; the device binds
/// real per-service fetches (ssh/sftp/ftp/smb) behind the same trait.
pub trait ExfilSource: Send + Sync {
    /// Read up to `max_bytes` from `path` on `host`. Fail-closed: `Err`
    /// is a malfunction or missing file — never an empty "successful"
    /// exfil.
    fn read(&self, host: &str, path: &str, max_bytes: u64) -> Result<Vec<u8>, LootError>;
}

/// The typed result of one executed exfil.
#[derive(Debug, Clone, PartialEq)]
pub struct ExfilOutcome {
    pub path: String,
    pub bytes: u64,
    /// Where the blob landed under `loot/data_stolen/`.
    pub stored_at: PathBuf,
}

/// One stolen-file record (the `data_stolen/stolen.jsonl` line).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StolenRecord {
    pub kind: String,
    pub host: String,
    pub service: String,
    pub path: String,
    pub bytes: u64,
}

/// Execute one gated exfil: read through the injected source, enforce the
/// cap fail-closed, store the blob + record under the loot taxonomy. The
/// caller reaches here only through the dispatch gate (arm `exfil`,
/// any-of-parents credential crack) — this is the executor, not the
/// decision point.
pub fn execute_exfil(
    source: &dyn ExfilSource,
    store: &LootStore,
    host: &str,
    service: &str,
    path: &str,
    max_bytes: u64,
) -> Result<ExfilOutcome, LootError> {
    let bytes = source.read(host, path, max_bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(LootError::TooLarge {
            got: bytes.len() as u64,
            cap: max_bytes,
        });
    }
    let len = bytes.len() as u64;
    let stored_at = store.record_stolen(host, service, path, bytes)?;
    Ok(ExfilOutcome {
        path: path.to_string(),
        bytes: len,
        stored_at,
    })
}

// ---------------------------------------------------------------------------
// The loot store (§8.8 taxonomy, typed manifests)
// ---------------------------------------------------------------------------

/// One vuln-assessment record (the `findings/findings.jsonl` line).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingRecord {
    pub kind: String,
    pub host: String,
    pub count: u32,
}

/// One cracked-credential record (the `potfile/crackedpwd.jsonl` line).
/// SENSITIVE: the local cracked pool — hygiene rules apply (§8.8 potfile/);
/// it never rides bus events (events carry host+service only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrackedRecord {
    pub host: String,
    pub service: String,
    pub user: String,
    pub password: String,
}

/// The run report (the `reports/` artifact): what the hunt produced, in
/// one typed document — the §9-M3 "report" exit deliverable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportDoc {
    pub generated_epoch_s: u64,
    pub hosts_discovered: usize,
    pub cracked: Vec<(String, String)>,
    pub loot: Vec<(String, u64)>,
    pub findings: Vec<(String, u32)>,
    pub xp: i32,
}

/// The typed loot/taxonomy writer: one data root, the §8.8 layout,
/// deterministic JSONL records, exfil blobs as files. Deterministic
/// overwrite semantics for manifests (the engine's books are the source
/// of truth; the taxonomy mirrors them), append-free within a run.
#[derive(Debug, Clone)]
pub struct LootStore {
    root: PathBuf,
}

impl LootStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        LootStore { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn loot_dir(&self) -> PathBuf {
        self.root.join("loot")
    }

    /// The §8.8 taxonomy directories (created on demand). The potfile
    /// directory is owner-only from creation (§8.6/§8.8 hygiene: the
    /// cracked pool is sensitive — m5 secrets audit).
    fn ensure_dirs(&self) -> Result<(), LootError> {
        std::fs::create_dir_all(self.loot_dir().join("data_stolen"))?;
        std::fs::create_dir_all(self.loot_dir().join("findings"))?;
        std::fs::create_dir_all(self.loot_dir().join("reports"))?;
        let potfile = self.root.join("potfile");
        std::fs::create_dir_all(&potfile)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&potfile, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    /// Sanitize a blob name from (service, host, path): deterministic,
    /// filesystem-safe, collision-resistant (the full path is hashed).
    fn blob_name(service: &str, host: &str, path: &str) -> String {
        // FNV-1a 64 — deterministic across runs/platforms (no hasher
        // seed variability), good enough for a local collision check.
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in path.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x100_0000_01b3);
        }
        format!("{service}@{host}-{h:016x}.bin")
    }

    /// Store one stolen file: the blob under `loot/data_stolen/` + the
    /// typed record in `stolen.jsonl` (deterministic overwrite of the
    /// manifest — the records mirror the engine's books).
    pub fn record_stolen(
        &self,
        host: &str,
        service: &str,
        path: &str,
        bytes: Vec<u8>,
    ) -> Result<PathBuf, LootError> {
        self.ensure_dirs()?;
        let dir = self.loot_dir().join("data_stolen");
        let name = Self::blob_name(service, host, path);
        let blob = dir.join(&name);
        std::fs::write(&blob, &bytes)?;
        let rec = StolenRecord {
            kind: "stolen".to_string(),
            host: host.to_string(),
            service: service.to_string(),
            path: path.to_string(),
            bytes: bytes.len() as u64,
        };
        Self::append_jsonl(&dir.join("stolen.jsonl"), &rec)?;
        Ok(blob)
    }

    /// Append one typed record as a JSONL line (the engine's books are
    /// the source of truth; manifests accumulate under engine
    /// management — §8.8 — so appends, never overwrites).
    fn append_jsonl<T: Serialize>(path: &Path, rec: &T) -> Result<(), LootError> {
        use std::io::Write;
        let line = serde_json::to_string(rec).map_err(|e| LootError::Io(e.to_string()))?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        f.write_all((line + "\n").as_bytes())?;
        Ok(())
    }

    /// Record one vuln-assessment finding (deterministic manifest
    /// overwrite; `findings/` is the taxonomy home, not the loot root).
    pub fn record_findings(&self, findings: &[(String, u32)]) -> Result<(), LootError> {
        self.ensure_dirs()?;
        let dir = self.loot_dir().join("findings");
        let mut lines = Vec::new();
        for (host, count) in findings {
            let rec = FindingRecord {
                kind: "vuln".to_string(),
                host: host.clone(),
                count: *count,
            };
            lines.push(serde_json::to_string(&rec).map_err(|e| LootError::Io(e.to_string()))?);
        }
        let mut out = lines.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        std::fs::write(dir.join("findings.jsonl"), out)?;
        Ok(())
    }

    /// Record one cracked credential into the potfile (§8.8: sensitive —
    /// the local cracked pool; never rides bus events). Appends: every
    /// crack of the run lands in the pool exactly once. Owner-only on
    /// disk (§8.6 hygiene, m5 secrets audit): file 0600.
    pub fn record_cracked(&self, rec: &CrackedRecord) -> Result<(), LootError> {
        self.ensure_dirs()?;
        let path = self.root.join("potfile").join("crackedpwd.jsonl");
        Self::append_jsonl(&path, rec)?;
        crate::state_store::make_private(&path).map_err(|e| LootError::Io(e.to_string()))?;
        Ok(())
    }

    /// Write one report: `reports/report-<epoch>.json` + `latest.json`
    /// (the pointer consumers read).
    pub fn write_report(&self, doc: &ReportDoc) -> Result<PathBuf, LootError> {
        self.ensure_dirs()?;
        let dir = self.loot_dir().join("reports");
        let body = serde_json::to_string_pretty(doc).map_err(|e| LootError::Io(e.to_string()))?;
        let dated = dir.join(format!("report-{}.json", doc.generated_epoch_s));
        std::fs::write(&dated, &body)?;
        std::fs::write(dir.join("latest.json"), &body)?;
        Ok(dated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wifikitty-loot-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    /// Fake filesystem: scripted files, fail-closed on misses.
    struct FakeFs {
        files: Vec<(String, String, Vec<u8>)>,
    }

    impl ExfilSource for FakeFs {
        fn read(&self, host: &str, path: &str, _max: u64) -> Result<Vec<u8>, LootError> {
            self.files
                .iter()
                .find(|(h, p, _)| h == host && p == path)
                .map(|(_, _, b)| b.clone())
                .ok_or_else(|| LootError::Source(format!("{host}:{path} missing")))
        }
    }

    /// The §8.8 taxonomy round-trip: every artifact lands where the plan
    /// says, typed and parseable; the potfile is where cracked
    /// credentials live (and nowhere on the event spine).
    #[test]
    fn taxonomy_round_trip() {
        let root = temp_root("round-trip");
        let store = LootStore::new(&root);

        let blob = store
            .record_stolen("10.0.0.52", "ssh", "/etc/issue", b"hello loot".to_vec())
            .expect("stolen recorded");
        assert!(blob.starts_with(root.join("loot").join("data_stolen")));
        assert!(blob.exists(), "the blob file exists");

        store
            .record_findings(&[("10.0.0.20".to_string(), 1u32), ("10.0.0.31".into(), 2)])
            .expect("findings recorded");

        store
            .record_cracked(&CrackedRecord {
                host: "10.0.0.52".into(),
                service: "ssh".into(),
                user: "pi".into(),
                password: "wifikitty-demo".into(),
            })
            .expect("cracked recorded");
        // A second crack appends: the pool holds every crack of the run,
        // exactly once each (no overwrite clobbering).
        store
            .record_cracked(&CrackedRecord {
                host: "10.0.0.31".into(),
                service: "ftp".into(),
                user: "admin".into(),
                password: "nas-demo".into(),
            })
            .expect("cracked recorded");

        let doc = ReportDoc {
            generated_epoch_s: 1_700_000_000,
            hosts_discovered: 4,
            cracked: vec![("10.0.0.52".into(), "ssh".into())],
            loot: vec![("/loot/data_stolen/ssh@10.0.0.52".into(), 10)],
            findings: vec![("10.0.0.20".into(), 1)],
            xp: 450,
        };
        let report = store.write_report(&doc).expect("report written");
        assert!(report.starts_with(root.join("loot").join("reports")));

        // Every artifact parses back as its typed shape.
        let stolen_raw =
            std::fs::read_to_string(root.join("loot/data_stolen/stolen.jsonl")).expect("stolen");
        let stolen: StolenRecord = serde_json::from_str(stolen_raw.trim()).expect("typed");
        assert_eq!(stolen.kind, "stolen");
        assert_eq!(stolen.bytes, 10);
        let findings_raw =
            std::fs::read_to_string(root.join("loot/findings/findings.jsonl")).expect("findings");
        let found: Vec<FindingRecord> = findings_raw
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("typed"))
            .collect();
        assert_eq!(found.len(), 2);
        let pot_raw =
            std::fs::read_to_string(root.join("potfile/crackedpwd.jsonl")).expect("potfile");
        let pot_lines: Vec<CrackedRecord> = pot_raw
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("typed"))
            .collect();
        assert_eq!(pot_lines.len(), 2, "the pool appends every crack");
        assert_eq!(pot_lines[0].user, "pi");
        assert_eq!(pot_lines[1].host, "10.0.0.31");
        let latest: ReportDoc = serde_json::from_str(
            &std::fs::read_to_string(root.join("loot/reports/latest.json")).expect("latest"),
        )
        .expect("typed");
        assert_eq!(latest.xp, 450);
        assert_eq!(latest.hosts_discovered, 4);
        // Dated + latest agree.
        assert_eq!(
            std::fs::read_to_string(&report).expect("dated"),
            std::fs::read_to_string(root.join("loot/reports/latest.json")).expect("latest")
        );

        std::fs::remove_dir_all(&root).ok();
    }

    /// Exfil execution: the injected source feeds the taxonomy, the cap
    /// is enforced fail-closed (no silent clipping), misses propagate.
    #[test]
    fn exfil_is_capped_and_fail_closed() {
        let root = temp_root("exfil");
        let store = LootStore::new(&root);
        let fs = FakeFs {
            files: vec![
                (
                    "10.0.0.52".to_string(),
                    "/etc/issue".to_string(),
                    b"banner".to_vec(),
                ),
                ("10.0.0.52".to_string(), "/big".to_string(), vec![7u8; 100]),
            ],
        };

        // Happy path: bytes land under data_stolen/, record is typed.
        let out = execute_exfil(&fs, &store, "10.0.0.52", "ssh", "/etc/issue", 1_048_576)
            .expect("exfil ok");
        assert_eq!(out.bytes, 6);
        assert_eq!(out.path, "/etc/issue");
        assert!(out.stored_at.exists());

        // Cap enforcement: a source that overshoots is refused, not
        // silently clipped (the cap is a safety bound).
        let err = execute_exfil(&fs, &store, "10.0.0.52", "ssh", "/big", 50)
            .expect_err("overshoot refuses");
        assert!(matches!(err, LootError::TooLarge { got: 100, cap: 50 }));

        // Misses propagate fail-closed — no empty "successful" exfil.
        let err = execute_exfil(&fs, &store, "10.0.0.52", "ssh", "/nope", 1024)
            .expect_err("missing file fails");
        assert!(matches!(err, LootError::Source(_)));

        std::fs::remove_dir_all(&root).ok();
    }

    /// Battery-aware retry (§9-M3 exit): AC/unknown pass through, low
    /// battery stretches cooldowns, critical pauses attacks. Never
    /// punished for uncertainty.
    #[test]
    fn battery_scales_retry_delay() {
        let policy = BatteryPolicy::default();
        let base = RetryPolicy {
            enabled: true,
            failed_cooldown_s: 600,
            success_cooldown_s: Some(900),
        };

        // AC + unknown + healthy battery: base policy, untouched.
        for power in [
            PowerState::OnAc,
            PowerState::Unknown,
            PowerState::Battery { pct: 80 },
        ] {
            let eff = policy.effective_retry(&base, &power);
            assert_eq!(eff, base, "{power:?} is never punished");
            assert!(policy.attacks_allowed(&power));
        }

        // Low battery (<= 20): cooldowns stretch by the multiplier.
        let low = PowerState::Battery { pct: 10 };
        let eff = policy.effective_retry(&base, &low);
        assert_eq!(eff.failed_cooldown_s, 1200);
        assert_eq!(eff.success_cooldown_s, Some(1800));
        assert!(policy.attacks_allowed(&low), "low still attacks");

        // Boundary: exactly at the threshold is low; one above is not.
        let edge = PowerState::Battery { pct: 20 };
        assert_eq!(policy.effective_retry(&base, &edge).failed_cooldown_s, 1200);
        let ok = PowerState::Battery { pct: 21 };
        assert_eq!(policy.effective_retry(&base, &ok), base);

        // Critical (<= 5): attacks pause — the effective policy stretches
        // to effectively-forever and attacks_allowed says no.
        let crit = PowerState::Battery { pct: 5 };
        assert!(!policy.attacks_allowed(&crit));
        let eff = policy.effective_retry(&base, &crit);
        assert!(eff.failed_cooldown_s > base.failed_cooldown_s * 1000);
        let zero = PowerState::Battery { pct: 0 };
        assert!(!policy.attacks_allowed(&zero));
    }

    /// §8.6/§8.8 secrets hygiene (m5 secrets audit): the cracked pool is
    /// the sensitive book — owner-only on disk (file 0600, dir 0700,
    /// from creation) with the credentials intact. On a networked
    /// buttonless device, plaintext credentials never sit world-readable.
    #[test]
    #[cfg(unix)]
    fn potfile_is_owner_only() {
        use std::os::unix::fs::MetadataExt;
        let root = temp_root("private-potfile");
        let store = LootStore::new(&root);
        store
            .record_cracked(&CrackedRecord {
                host: "10.0.0.5".into(),
                service: "ssh".into(),
                user: "admin".into(),
                password: "s3cret".into(),
            })
            .expect("record");
        let path = root.join("potfile").join("crackedpwd.jsonl");
        let file_mode = std::fs::metadata(&path).expect("meta").mode() & 0o777;
        let dir_mode = std::fs::metadata(root.join("potfile"))
            .expect("meta")
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "potfile must be owner-only");
        assert_eq!(dir_mode, 0o700, "potfile dir must be owner-only");
        let raw = std::fs::read_to_string(&path).expect("read");
        assert!(raw.contains("s3cret"), "contents intact: {raw}");
        std::fs::remove_dir_all(&root).ok();
    }
}
