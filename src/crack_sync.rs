//! Crack-sync backends (§8.5): the async crack-result pipeline.
//!
//! `crack-sync (wpa-sec | local potfile | manual import; opportunistic,
//! offline-first) → manifest update (cracked) → composite reward`. The
//! engine's only crack path is the [`CrackBackend`] seam: manifests feed
//! submissions, backends answer with [`CrackOutcome`]s, and the reward
//! loop consumes the results — never the reverse.
//!
//! Offline-first ordering: local sources (potfile, manual import) are
//! checked before anything that touches the network; a transport failure
//! is always `Pending` (replay, never loss, never a false crack). The
//! wpa-sec flow is a state machine over an injected [`HttpTransport`] —
//! tested against a fake server here, bound to a real transport on device
//! (clean-room mirror of the community upload/poll result API).
//!
//! Sidecar gating (§8.3): only verified, crackable material is ever
//! uploaded — partial captures stay put (no wasted upload window).

use std::collections::HashMap;
use std::path::Path;

use crate::manifest::{CaptureQuality, ManifestEntry, ManifestState, HASHCAT_MODE_WPA};

/// The result of one sync attempt against one manifest entry (§8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrackOutcome {
    /// Confirmed crack. `psk` is `Some` when the backend knows the
    /// password (the manifest stores it; §8.8 hygiene rules apply).
    Cracked {
        psk: Option<String>,
        backend: &'static str,
    },
    /// Inconclusive — the row stays Submitted and is retried next epoch
    /// (replay, not loss). Transport errors, unspent poll budgets, and
    /// malformed answers all land here: fail closed, never a false crack.
    Pending { backend: &'static str },
    /// Conclusive "no answer yet" for this attempt (e.g. the poll budget
    /// is spent). The row still stays Submitted — the targeting policy
    /// (§8.5 skip-cracked/backoff/reverify) decides what happens next.
    Negative { backend: &'static str },
}

/// The crack-sync seam: the engine's only path to a crack result.
///
/// Implementations must be *opportunistic* (cheap to call every epoch),
/// *offline-first* (never require the network to make progress), and
/// *fail closed* (an error is `Pending`, never `Cracked`).
pub trait CrackBackend {
    /// Provenance name for events + audit (e.g. "wpa-sec", "potfile").
    fn name(&self) -> &'static str;

    /// Sync one manifest entry. `entry` is a snapshot (the engine clones
    /// rows before calling), `now` is the injected epoch clock.
    fn check(&mut self, entry: &ManifestEntry, now_epoch_s: u64) -> CrackOutcome;
}

/// Adapter keeping pre-M2 call sites (demos, tests) working: a plain
/// `Fn(&str) -> bool` predicate. `true` → cracked (no PSK known),
/// `false` → pending (retry next epoch — the M1 semantics, unchanged).
pub struct ClosureBackend<F: Fn(&str) -> bool>(pub F);

impl<F: Fn(&str) -> bool> CrackBackend for ClosureBackend<F> {
    fn name(&self) -> &'static str {
        "oracle"
    }

    fn check(&mut self, entry: &ManifestEntry, _now_epoch_s: u64) -> CrackOutcome {
        if (self.0)(&entry.bssid) {
            CrackOutcome::Cracked {
                psk: None,
                backend: "oracle",
            }
        } else {
            CrackOutcome::Pending { backend: "oracle" }
        }
    }
}

// ---- the injectable HTTP seam (wpa-sec's transport) ----------------------

/// One HTTP response (status + body; the backends parse JSON bodies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// The injectable HTTP transport. `Err` is a transport-level failure
/// (offline, DNS, TLS, quota page) — backends treat it as `Pending`,
/// never as a crack result (offline-first, §8.5). The device binds this
/// to a real client; tests bind it to a fake server.
pub trait HttpTransport {
    fn request(&self, method: &str, url: &str, body: Option<&[u8]>)
        -> Result<HttpResponse, String>;
}

// ---- wpa-sec: the HTTP state machine --------------------------------------

/// Tunables for the wpa-sec state machine (§8.5). Defaults are
/// quota-friendly; tests script their own.
#[derive(Debug, Clone)]
pub struct WpaSecConfig {
    /// Result-API base URL; `&target=<bssid>&show=1` is appended for
    /// polls, the base itself receives uploads.
    pub api_base: String,
    /// Minimum gap between ANY two uploads (global rate limiter — the
    /// community endpoint is a shared quota).
    pub upload_interval_s: u64,
    /// Minimum gap between polls of one BSSID.
    pub poll_interval_s: u64,
    /// Poll budget per BSSID; spent budget → [`CrackOutcome::Negative`]
    /// until the row cracks or the manifest resets it.
    pub max_polls: u32,
}

impl Default for WpaSecConfig {
    fn default() -> Self {
        Self {
            api_base: "https://wpa-sec.stanev.org/?api".into(),
            upload_interval_s: 900,
            poll_interval_s: 300,
            max_polls: 10,
        }
    }
}

/// Per-BSSID upload/poll state of the wpa-sec state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadState {
    Uploaded {
        at_epoch_s: u64,
    },
    Polling {
        polls: u32,
        last_poll_epoch_s: u64,
    },
    /// Terminally answered (cracked): never uploads or polls again —
    /// the machine stays idempotent even if handed a stale row.
    Done,
}

/// wpa-sec backend: upload once, poll within budget, parse the result.
///
/// Clean-room state machine over [`HttpTransport`] mirroring the
/// community flow (jayofelony `wpa-sec.py` precedent, ADR-0008):
/// POST the capture *metadata* (§8.3 sidecar shape — the crack loop
/// never re-parses pcaps), then GET the result API until it answers
/// `cracked` (with PSK), `pending`, or `failed`. Every failure mode —
/// transport error, non-200, malformed JSON, unknown status — is
/// `Pending`/`Negative`: a garbage answer can never manufacture a crack.
pub struct WpaSecBackend {
    transport: Box<dyn HttpTransport>,
    config: WpaSecConfig,
    uploads: HashMap<String, UploadState>,
    /// Global upload rate limiter (epoch s of the last upload; 0 = never).
    last_upload_epoch_s: u64,
    /// Fail-closed counter: answers that arrived but could not be parsed.
    malformed_responses: u32,
}

impl WpaSecBackend {
    pub fn new(transport: Box<dyn HttpTransport>, config: WpaSecConfig) -> Self {
        Self {
            transport,
            config,
            uploads: HashMap::new(),
            last_upload_epoch_s: 0,
            malformed_responses: 0,
        }
    }

    /// Number of unparseable answers observed (diagnostics only — the
    /// counter never influences crack results).
    pub fn malformed_responses(&self) -> u32 {
        self.malformed_responses
    }

    fn upload(&mut self, entry: &ManifestEntry, now: u64) -> CrackOutcome {
        let bssid = &entry.bssid;
        // Rate limiter: one upload per interval, globally (shared quota).
        if self.last_upload_epoch_s > 0
            && now.saturating_sub(self.last_upload_epoch_s) < self.config.upload_interval_s
        {
            return CrackOutcome::Pending {
                backend: self.name(),
            };
        }
        // Sidecar gating (§8.3): only verified, crackable material is
        // ever uploaded — partials would burn the quota for nothing.
        if !matches!(entry.quality, CaptureQuality::Pmkid | CaptureQuality::Eapol) {
            return CrackOutcome::Pending {
                backend: self.name(),
            };
        }
        let url = format!("{}&target={}", self.config.api_base, bssid);
        // Upload the sidecar metadata, not the pcap: the server keys
        // results by target BSSID; the device later supplies the pcap
        // path for the real upload body.
        let body = serde_json::json!({
            "bssid": entry.bssid,
            "ssid": entry.ssid,
            "channel": entry.channel,
            "pmf": entry.pmf,
            "quality": format!("{:?}", entry.quality).to_lowercase(),
            "hashcat_mode": HASHCAT_MODE_WPA,
        });
        match self
            .transport
            .request("POST", &url, Some(body.to_string().as_bytes()))
        {
            Ok(resp) if resp.status == 200 => {
                self.uploads
                    .insert(bssid.clone(), UploadState::Uploaded { at_epoch_s: now });
                self.last_upload_epoch_s = now;
                CrackOutcome::Pending {
                    backend: self.name(),
                }
            }
            // Transport error or non-200 (quota page, 5xx): retry next
            // epoch — the upload is NOT recorded, so the limiter is not
            // spent on a request that never landed.
            _ => CrackOutcome::Pending {
                backend: self.name(),
            },
        }
    }

    fn poll(&mut self, bssid: &str, now: u64) -> CrackOutcome {
        // The budget is spent even when the poll fails — quota-friendly
        // and deterministic (a dead endpoint cannot poll forever).
        let polls = match self.uploads.get(bssid) {
            Some(UploadState::Polling { polls, .. }) => *polls,
            _ => 0,
        };
        self.uploads.insert(
            bssid.to_string(),
            UploadState::Polling {
                polls: polls + 1,
                last_poll_epoch_s: now,
            },
        );
        let url = format!("{}&target={bssid}&show=1", self.config.api_base);
        let resp = match self.transport.request("GET", &url, None) {
            Ok(resp) if resp.status == 200 => resp,
            _ => {
                return CrackOutcome::Pending {
                    backend: self.name(),
                }
            }
        };
        let parsed: serde_json::Value = match serde_json::from_str(&resp.body) {
            Ok(v) => v,
            Err(_) => {
                self.malformed_responses += 1;
                return CrackOutcome::Pending {
                    backend: self.name(),
                };
            }
        };
        match parsed.get("status").and_then(|s| s.as_str()) {
            Some("cracked") => {
                let psk = parsed
                    .get("psk")
                    .and_then(|p| p.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                self.uploads.insert(bssid.to_string(), UploadState::Done);
                CrackOutcome::Cracked {
                    psk,
                    backend: self.name(),
                }
            }
            Some("pending") => CrackOutcome::Pending {
                backend: self.name(),
            },
            Some("failed") => CrackOutcome::Negative {
                backend: self.name(),
            },
            // Unknown or missing status: unparseable as far as cracking
            // is concerned — fail closed, count it, retry.
            _ => {
                self.malformed_responses += 1;
                CrackOutcome::Pending {
                    backend: self.name(),
                }
            }
        }
    }
}

impl CrackBackend for WpaSecBackend {
    fn name(&self) -> &'static str {
        "wpa-sec"
    }

    fn check(&mut self, entry: &ManifestEntry, now_epoch_s: u64) -> CrackOutcome {
        // Only in-flight material syncs; Cracked is terminal, and a
        // Captured row has nothing uploaded yet (the engine submits).
        if entry.state == ManifestState::Cracked {
            return CrackOutcome::Pending {
                backend: self.name(),
            };
        }
        match self.uploads.get(&entry.bssid) {
            None => self.upload(entry, now_epoch_s),
            Some(UploadState::Done) => CrackOutcome::Pending {
                backend: self.name(),
            },
            Some(UploadState::Uploaded { at_epoch_s }) => {
                if now_epoch_s.saturating_sub(*at_epoch_s) < self.config.poll_interval_s {
                    return CrackOutcome::Pending {
                        backend: self.name(),
                    };
                }
                self.poll(&entry.bssid, now_epoch_s)
            }
            Some(UploadState::Polling {
                polls,
                last_poll_epoch_s,
            }) => {
                if *polls >= self.config.max_polls {
                    return CrackOutcome::Negative {
                        backend: self.name(),
                    };
                }
                if now_epoch_s.saturating_sub(*last_poll_epoch_s) < self.config.poll_interval_s {
                    return CrackOutcome::Pending {
                        backend: self.name(),
                    };
                }
                self.poll(&entry.bssid, now_epoch_s)
            }
        }
    }
}

// ---- local potfile ---------------------------------------------------------

/// Local potfile backend (§8.5/§8.8 `potfile/`): the cracked pool kept
/// on device. Plain-text `SSID:PMK` lines — the hashcat-22000 known-PSK
/// convention. Offline-first: checked before any network backend, and a
/// hit answers without a single packet leaving the device.
///
/// Potfiles accumulate junk over a device's life, so malformed lines are
/// skipped (counted, never fatal) — unlike operator-supplied manual
/// imports, which fail loud.
#[derive(Debug, Default)]
pub struct PotfileBackend {
    entries: HashMap<String, String>,
    malformed_lines: u32,
}

impl PotfileBackend {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Parse potfile text (`SSID:PMK` per line). Lines without the
    /// `SSID:PMK` shape are skipped and counted.
    pub fn from_text(text: &str) -> Self {
        let mut entries = HashMap::new();
        let mut malformed_lines = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match line.split_once(':') {
                Some((ssid, psk)) if !ssid.is_empty() && !psk.is_empty() => {
                    entries.insert(ssid.to_string(), psk.to_string());
                }
                _ => malformed_lines += 1,
            }
        }
        Self {
            entries,
            malformed_lines,
        }
    }

    /// Load the §8.8 potfile. Missing file = first boot (empty pool,
    /// `Negative` answers — offline-first means "no local knowledge",
    /// never an error).
    pub fn load_or_empty(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Self::from_text(&text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::empty()),
            Err(e) => Err(format!("potfile read: {e}")),
        }
    }

    pub fn malformed_lines(&self) -> u32 {
        self.malformed_lines
    }
}

impl CrackBackend for PotfileBackend {
    fn name(&self) -> &'static str {
        "potfile"
    }

    fn check(&mut self, entry: &ManifestEntry, _now_epoch_s: u64) -> CrackOutcome {
        if entry.state == ManifestState::Cracked {
            return CrackOutcome::Pending {
                backend: self.name(),
            };
        }
        match self.entries.get(&entry.ssid) {
            Some(psk) => CrackOutcome::Cracked {
                psk: Some(psk.clone()),
                backend: "potfile",
            },
            // Conclusive for the local pool: the PSK is not known here.
            None => CrackOutcome::Negative { backend: "potfile" },
        }
    }
}

// ---- manual import ----------------------------------------------------------

/// Manual-import backend (§8.5): operator-supplied known cracks — the
/// pwnagotchi manual-import flow, typed. Strict JSONL lines
/// (`{"bssid": "...", "psk": "..."}`); a malformed line is an operator
/// error and fails loud (unlike the junk-tolerant potfile).
#[derive(Debug, Default)]
pub struct ManualBackend {
    entries: HashMap<String, String>,
}

impl ManualBackend {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Parse strict JSONL import lines. Any malformed line is an error.
    pub fn from_text(text: &str) -> Result<Self, String> {
        let mut entries = HashMap::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let v: serde_json::Value = serde_json::from_str(line)
                .map_err(|e| format!("manual import line {}: {e}", i + 1))?;
            let bssid = v
                .get("bssid")
                .and_then(|b| b.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("manual import line {}: missing bssid", i + 1))?;
            let psk = v
                .get("psk")
                .and_then(|p| p.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("manual import line {}: missing psk", i + 1))?;
            entries.insert(bssid.to_string(), psk.to_string());
        }
        Ok(Self { entries })
    }

    /// Runtime import API (CLI/UI hands known cracks straight in).
    pub fn insert(&mut self, bssid: &str, psk: &str) {
        self.entries.insert(bssid.to_string(), psk.to_string());
    }
}

impl CrackBackend for ManualBackend {
    fn name(&self) -> &'static str {
        "manual"
    }

    fn check(&mut self, entry: &ManifestEntry, _now_epoch_s: u64) -> CrackOutcome {
        if entry.state == ManifestState::Cracked {
            return CrackOutcome::Pending {
                backend: self.name(),
            };
        }
        match self.entries.get(&entry.bssid) {
            Some(psk) => CrackOutcome::Cracked {
                psk: Some(psk.clone()),
                backend: "manual",
            },
            None => CrackOutcome::Negative { backend: "manual" },
        }
    }
}

// ---- the pipeline -----------------------------------------------------------

/// Ordered backend pipeline (§8.5: opportunistic, offline-first). The
/// first confirmed crack wins and carries its provenance; a network
/// backend is only reached when every source before it has nothing.
/// With no backend cracked and at least one pending, the pipeline is
/// pending; otherwise negative (no false answers, ever).
pub struct CrackSyncPipeline {
    backends: Vec<Box<dyn CrackBackend>>,
}

impl CrackSyncPipeline {
    pub fn new(backends: Vec<Box<dyn CrackBackend>>) -> Self {
        Self { backends }
    }

    pub fn is_empty(&self) -> bool {
        self.backends.is_empty()
    }
}

impl CrackBackend for CrackSyncPipeline {
    fn name(&self) -> &'static str {
        "pipeline"
    }

    fn check(&mut self, entry: &ManifestEntry, now_epoch_s: u64) -> CrackOutcome {
        let mut any_pending = false;
        for backend in &mut self.backends {
            match backend.check(entry, now_epoch_s) {
                // Provenance rides along: the event names the backend
                // that actually cracked, not the pipeline.
                cracked @ CrackOutcome::Cracked { .. } => return cracked,
                CrackOutcome::Pending { .. } => any_pending = true,
                CrackOutcome::Negative { .. } => {}
            }
        }
        if any_pending {
            CrackOutcome::Pending {
                backend: "pipeline",
            }
        } else {
            CrackOutcome::Negative {
                backend: "pipeline",
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_engine::{CaptureConfig, CaptureEngine};
    use crate::catalog::Catalog;
    use crate::dispatch::{RetryPolicy, ScopePolicy};
    use crate::event_bus::{EngineEvent, EventBus};
    use crate::manifest::ManifestStore;
    use crate::rewards::{RewardLedger, XP_PER_CRACK};
    use crate::sim::{demo_aps, demo_arms, FakeRadioDriver, DEMO_NOW_EPOCH_S};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex};

    const T0: u64 = DEMO_NOW_EPOCH_S;

    fn submitted_entry(bssid: &str, ssid: &str, quality: CaptureQuality) -> ManifestEntry {
        let mut store = ManifestStore::new();
        store.record_capture(bssid, ssid, 6, false, quality, T0);
        store
            .mark_submitted(bssid, T0)
            .expect("captured -> submitted");
        store.get(bssid).expect("row").clone()
    }

    fn fast_config() -> WpaSecConfig {
        WpaSecConfig {
            api_base: "https://fake.wpa-sec.test/?api".into(),
            upload_interval_s: 0,
            poll_interval_s: 0,
            max_polls: 5,
        }
    }

    /// Fake HTTP server: scripted per-method response queues (popped in
    /// order, for error injection) plus a crack-target table for
    /// order-independent result scripting. POSTs with an empty queue are
    /// accepted (the endpoint takes uploads asynchronously); GETs with an
    /// empty queue answer "cracked" for listed targets and are otherwise
    /// unreachable. Every request is recorded.
    #[derive(Default)]
    struct FakeHttpServer {
        /// Targets whose poll answers "cracked" (substring match on url).
        crack_targets: Vec<String>,
        post_queue: VecDeque<Result<HttpResponse, String>>,
        get_queue: VecDeque<Result<HttpResponse, String>>,
        requests: Vec<(String, String)>,
    }

    impl FakeHttpServer {
        fn ok(body: &str) -> HttpResponse {
            HttpResponse {
                status: 200,
                body: body.into(),
            }
        }

        fn cracked_body(bssid: &str) -> String {
            format!(r#"{{"status":"cracked","psk":"pw-{bssid}"}}"#)
        }

        fn handle(&mut self, method: &str, url: &str) -> Result<HttpResponse, String> {
            self.requests.push((method.into(), url.into()));
            let queue = if method == "POST" {
                &mut self.post_queue
            } else {
                &mut self.get_queue
            };
            if let Some(r) = queue.pop_front() {
                return r;
            }
            if method == "POST" {
                return Ok(Self::ok("accepted"));
            }
            if self.crack_targets.iter().any(|t| url.contains(t)) {
                let bssid = url
                    .split("target=")
                    .nth(1)
                    .and_then(|s| s.split('&').next())
                    .unwrap_or("");
                return Ok(Self::ok(&Self::cracked_body(bssid)));
            }
            Err("offline".into())
        }
    }

    /// Shared handle so tests can inspect the server after the backend
    /// has taken ownership of the transport.
    struct SharedFake(Rc<RefCell<FakeHttpServer>>);

    impl HttpTransport for SharedFake {
        fn request(
            &self,
            method: &str,
            url: &str,
            _body: Option<&[u8]>,
        ) -> Result<HttpResponse, String> {
            self.0.borrow_mut().handle(method, url)
        }
    }

    /// The wpa-sec state machine end-to-end: upload once → poll →
    /// cracked with PSK. The machine is idempotent afterwards, and the
    /// upload happened exactly once (not a retry loop).
    #[test]
    fn wpa_sec_state_machine_uploads_then_polls_to_crack() {
        let entry = submitted_entry("02:aa:bb:00:00:01", "mesh-home", CaptureQuality::Pmkid);
        let srv = Rc::new(RefCell::new(FakeHttpServer {
            crack_targets: vec!["02:aa:bb:00:00:01".into()],
            ..Default::default()
        }));
        let mut backend = WpaSecBackend::new(Box::new(SharedFake(Rc::clone(&srv))), fast_config());

        // First check uploads (POST) and stays pending — results are async.
        assert_eq!(
            backend.check(&entry, T0),
            CrackOutcome::Pending { backend: "wpa-sec" }
        );
        // The next check polls and gets the crack answer.
        assert_eq!(
            backend.check(&entry, T0 + 1),
            CrackOutcome::Cracked {
                psk: Some("pw-02:aa:bb:00:00:01".into()),
                backend: "wpa-sec"
            }
        );
        // Exactly one POST + one GET (the result API with show=1).
        let requests = srv.borrow().requests.clone();
        assert_eq!(requests.len(), 2, "one POST + one GET: {requests:?}");
        assert_eq!(requests[0].0, "POST");
        assert_eq!(requests[1].0, "GET");
        assert!(requests[1].1.contains("show=1"));
        // Idempotent after the crack: a stale Submitted row never
        // re-uploads or re-polls.
        assert_eq!(
            backend.check(&entry, T0 + 2),
            CrackOutcome::Pending { backend: "wpa-sec" }
        );
        assert_eq!(srv.borrow().requests.len(), 2, "no traffic after Done");
    }

    /// Fail-closed contract: transport errors, malformed JSON, and
    /// unknown statuses are never cracks — they are Pending, and the
    /// malformed counter records garbage answers for diagnostics only.
    /// A late real crack still lands while the budget is intact.
    #[test]
    fn wpa_sec_fails_closed_on_garbage_and_errors() {
        let entry = submitted_entry("02:aa:bb:00:00:02", "cafe", CaptureQuality::Eapol);
        let mut server = FakeHttpServer::default();
        // Poll answers, in order: garbage, unknown status, transport
        // error, then a late real crack.
        server
            .get_queue
            .push_back(Ok(FakeHttpServer::ok("{not json")));
        server
            .get_queue
            .push_back(Ok(FakeHttpServer::ok(r#"{"status":"weird"}"#)));
        server.get_queue.push_back(Err("offline".into()));
        server.get_queue.push_back(Ok(FakeHttpServer::ok(
            r#"{"status":"cracked","psk":"late-pw"}"#,
        )));
        let mut backend = WpaSecBackend::new(
            Box::new(SharedFake(Rc::new(RefCell::new(server)))),
            fast_config(),
        );

        assert_eq!(
            backend.check(&entry, T0),
            CrackOutcome::Pending { backend: "wpa-sec" },
            "upload accepted, still pending"
        );
        for i in 1..=3 {
            assert_eq!(
                backend.check(&entry, T0 + i),
                CrackOutcome::Pending { backend: "wpa-sec" },
                "garbage/error answer #{i} is pending, never a crack"
            );
        }
        assert_eq!(backend.malformed_responses(), 2, "garbage counted");
        // The late real crack still lands (budget intact).
        assert_eq!(
            backend.check(&entry, T0 + 4),
            CrackOutcome::Cracked {
                psk: Some("late-pw".into()),
                backend: "wpa-sec"
            }
        );
    }

    /// Poll budget + upload rate limiting: a spent budget answers
    /// Negative (the targeting policy takes over — no infinite pending),
    /// and the global upload interval keeps a second BSS from burning
    /// the shared quota.
    #[test]
    fn wpa_sec_poll_budget_and_upload_rate_limits() {
        let entry = submitted_entry("02:aa:bb:00:00:03", "lab", CaptureQuality::Pmkid);
        let other = submitted_entry("02:aa:bb:00:00:04", "other", CaptureQuality::Pmkid);
        let mut server = FakeHttpServer::default();
        // Polls always answer "pending" (never crack) — burn the budget.
        server
            .get_queue
            .extend((0..10).map(|_| Ok(FakeHttpServer::ok(r#"{"status":"pending"}"#))));
        let mut backend = WpaSecBackend::new(
            Box::new(SharedFake(Rc::new(RefCell::new(server)))),
            WpaSecConfig {
                max_polls: 2,
                upload_interval_s: 100,
                ..fast_config()
            },
        );

        // Upload #1 lands; polls answer pending until the budget is spent
        // (max_polls=2: two polls happen, then the budget reads Negative).
        assert_eq!(
            backend.check(&entry, T0),
            CrackOutcome::Pending { backend: "wpa-sec" }
        );
        assert_eq!(
            backend.check(&entry, T0 + 1),
            CrackOutcome::Pending { backend: "wpa-sec" }
        );
        assert_eq!(
            backend.check(&entry, T0 + 2),
            CrackOutcome::Pending { backend: "wpa-sec" }
        );
        assert_eq!(
            backend.check(&entry, T0 + 3),
            CrackOutcome::Negative { backend: "wpa-sec" },
            "poll budget spent -> negative, never pending forever"
        );
        // Upload rate limit: a different BSS inside the interval does not
        // upload (the limiter is global, quota-friendly).
        assert_eq!(
            backend.check(&other, T0 + 3),
            CrackOutcome::Pending { backend: "wpa-sec" },
            "upload interval blocks the second upload"
        );
        // After the interval it may upload.
        assert_eq!(
            backend.check(&other, T0 + 100),
            CrackOutcome::Pending { backend: "wpa-sec" }
        );
    }

    /// Sidecar gating (§8.3): partial material is never uploaded — the
    /// backend parks it as pending without touching the network.
    #[test]
    fn wpa_sec_never_uploads_partial_material() {
        let entry = submitted_entry("02:aa:bb:00:00:05", "partial", CaptureQuality::Partial);
        let srv = Rc::new(RefCell::new(FakeHttpServer::default()));
        let mut backend = WpaSecBackend::new(Box::new(SharedFake(Rc::clone(&srv))), fast_config());
        assert_eq!(
            backend.check(&entry, T0),
            CrackOutcome::Pending { backend: "wpa-sec" }
        );
        assert!(
            srv.borrow().requests.is_empty(),
            "partial material never reaches the network"
        );
    }

    /// Local sources answer offline with provenance: potfile hits by
    /// SSID (with PSK), manual hits by BSSID, misses are conclusive
    /// negatives, and junk tolerance differs by design (potfile skips +
    /// counts, manual fails loud).
    #[test]
    fn local_backends_answer_offline_with_provenance() {
        let entry = submitted_entry("02:aa:bb:00:00:06", "mesh-home", CaptureQuality::Eapol);
        let mut potfile = PotfileBackend::from_text("# comment\nmesh-home:s3cret\nbrokenline\n");
        assert_eq!(
            potfile.check(&entry, T0),
            CrackOutcome::Cracked {
                psk: Some("s3cret".into()),
                backend: "potfile"
            },
            "potfile answers by SSID, offline"
        );
        assert_eq!(potfile.malformed_lines(), 1, "junk skipped + counted");
        let unknown = submitted_entry("02:aa:bb:00:00:07", "unknown-net", CaptureQuality::Pmkid);
        assert_eq!(
            potfile.check(&unknown, T0),
            CrackOutcome::Negative { backend: "potfile" }
        );

        let mut manual = ManualBackend::from_text(r#"{"bssid":"02:aa:bb:00:00:07","psk":"op-pw"}"#)
            .expect("strict import");
        assert_eq!(
            manual.check(&unknown, T0),
            CrackOutcome::Cracked {
                psk: Some("op-pw".into()),
                backend: "manual"
            },
            "manual answers by BSSID"
        );
        // Strictness: operator data fails loud.
        assert!(ManualBackend::from_text("{broken\n").is_err());
        // Missing potfile = first boot, empty pool (never an error).
        let mut missing =
            PotfileBackend::load_or_empty(std::path::Path::new("/nonexistent/potfile"))
                .expect("first boot");
        assert_eq!(
            missing.check(&entry, T0),
            CrackOutcome::Negative { backend: "potfile" }
        );
    }

    /// Pipeline contract (§8.5 ordering): offline sources win before the
    /// network, provenance names the actual cracker, and an unreachable
    /// network is pending — never a false crack.
    #[test]
    fn pipeline_is_offline_first_and_never_false_cracks() {
        let entry = submitted_entry("02:aa:bb:00:00:08", "home", CaptureQuality::Eapol);
        let mut manual = ManualBackend::empty();
        manual.insert(&entry.bssid, "op-pw");
        let mut pipeline = CrackSyncPipeline::new(vec![
            Box::new(PotfileBackend::empty()),
            Box::new(manual),
            // Unreachable wpa-sec: if the pipeline ever reached it for
            // this entry, the request counter would show it.
            Box::new(WpaSecBackend::new(
                Box::new(SharedFake(Rc::new(RefCell::new(FakeHttpServer::default())))),
                fast_config(),
            )),
        ]);
        assert_eq!(
            pipeline.check(&entry, T0),
            CrackOutcome::Cracked {
                psk: Some("op-pw".into()),
                backend: "manual"
            },
            "manual cracks offline; provenance = manual"
        );

        // Nothing known anywhere + dead network = pending (retry later).
        let unknown = submitted_entry("02:aa:bb:00:00:09", "nowhere", CaptureQuality::Pmkid);
        assert_eq!(
            pipeline.check(&unknown, T0),
            CrackOutcome::Pending {
                backend: "pipeline"
            }
        );
    }

    /// THE seam contract (verification policy, §7): manifests → submit →
    /// crack results → reward inputs, end to end through the real engine
    /// with a real backend pipeline. Cracked rows store their confirmed
    /// PSKs; the reward ledger's two streams accrue exactly once per
    /// crack; CrackSync events carry backend provenance; later epochs
    /// double-count nothing (skip-captured + terminal Cracked), and
    /// never-cracked material stays in flight (replay, not loss).
    #[test]
    fn manifests_submit_crack_results_feed_reward_inputs() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let dir = std::env::temp_dir().join(format!(
            "wifikitty-crack-sync-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp root");
        let cfg = CaptureConfig {
            state_dir: Some(dir.clone()),
            ..Default::default()
        };

        // Backends (§8.5 offline-first): potfile pre-cracks mesh-home
        // offline; wpa-sec (fake server) cracks cafe-guest on a later
        // poll; lab-empty is never answered — the demo's no-false-XP
        // target, now proven through a real backend.
        let potfile = PotfileBackend::from_text("mesh-home:pot-pw\n");
        let server = FakeHttpServer {
            crack_targets: vec!["02:aa:bb:00:00:02".into()], // cafe-guest
            ..Default::default()
        };
        let wpa = WpaSecBackend::new(
            Box::new(SharedFake(Rc::new(RefCell::new(server)))),
            fast_config(),
        );
        let mut pipeline = CrackSyncPipeline::new(vec![Box::new(potfile), Box::new(wpa)]);

        let aps = demo_aps();
        let mut driver = FakeRadioDriver::new(aps.clone());
        let mut engine = CaptureEngine::new();
        let mut bus = EventBus::new();
        let ledger_arc = Arc::new(Mutex::new(RewardLedger::default()));
        let sink = ledger_arc.clone();
        bus.subscribe(move |event: &EngineEvent| sink.lock().expect("ledger").consume(event, T0));

        // Epoch 1: capture → submit → crack-sync. The potfile answers
        // mesh-home instantly; wpa-sec takes the uploads for cafe + lab
        // (async — results arrive on later polls).
        let r1 = engine
            .epoch(
                &catalog,
                &demo_arms(),
                &ScopePolicy::default(),
                &RetryPolicy::default(),
                &cfg,
                T0,
                &mut driver,
                &mut pipeline,
                &mut bus,
            )
            .expect("epoch 1");
        assert_eq!((r1.verified, r1.submitted), (3, 3));
        assert_eq!(
            r1.cracked, 1,
            "only the offline potfile crack lands in epoch 1"
        );
        assert_eq!(
            engine
                .manifest
                .get("02:aa:bb:00:00:01")
                .expect("mesh")
                .psk
                .as_deref(),
            Some("pot-pw"),
            "potfile PSK stored on the cracked row"
        );
        let ledger = ledger_arc.lock().expect("ledger");
        assert_eq!(ledger.xp, XP_PER_CRACK);
        assert_eq!(ledger.composite_delta, XP_PER_CRACK);
        assert_eq!(ledger.captures, 3);
        assert_eq!(ledger.cracks, 1);
        drop(ledger);

        // Epoch 2 (an hour later): wpa-sec's poll answers cafe-guest;
        // lab stays in flight (the server never answers it).
        let r2 = engine
            .epoch(
                &catalog,
                &demo_arms(),
                &ScopePolicy::default(),
                &RetryPolicy::default(),
                &cfg,
                T0 + 3_600,
                &mut driver,
                &mut pipeline,
                &mut bus,
            )
            .expect("epoch 2");
        assert_eq!(r2.cracked, 1, "the async wpa-sec crack lands in epoch 2");
        assert_eq!(r2.xp_delta, XP_PER_CRACK);
        assert_eq!(
            engine
                .manifest
                .get("02:aa:bb:00:00:02")
                .expect("cafe")
                .psk
                .as_deref(),
            Some("pw-02:aa:bb:00:00:02"),
            "wpa-sec PSK stored on the cracked row"
        );
        assert_eq!(
            engine.manifest.get("02:aa:bb:00:00:03").expect("lab").state,
            ManifestState::Submitted,
            "never-cracked material stays in flight (replay, not loss)"
        );
        assert_eq!(
            engine.manifest.get("02:aa:bb:00:00:03").expect("lab").psk,
            None,
            "no PSK without a confirmed crack"
        );

        // Reward inputs: two cracks total, each stream accrued exactly once.
        let ledger = ledger_arc.lock().expect("ledger");
        assert_eq!(ledger.xp, 2 * XP_PER_CRACK);
        assert_eq!(ledger.composite_delta, 2 * XP_PER_CRACK);
        assert_eq!(ledger.cracks, 2);
        assert_eq!(ledger.kill_feed.len(), 2);

        // Provenance: CrackSync events name the backend that answered.
        let backends: Vec<&str> = bus
            .events()
            .iter()
            .filter_map(|e| match e {
                EngineEvent::CrackSync { backend, .. } => Some(backend.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            backends.contains(&"potfile") && backends.contains(&"wpa-sec"),
            "events carry backend provenance: {backends:?}"
        );
        drop(ledger);

        // Epoch 3: everything settled — cracked rows are terminal for
        // the reward loop, lab re-syncs but stays uncracked, and no
        // stream moves again.
        let ledger_before = ledger_arc.lock().expect("ledger").clone();
        let r3 = engine
            .epoch(
                &catalog,
                &demo_arms(),
                &ScopePolicy::default(),
                &RetryPolicy::default(),
                &cfg,
                T0 + 7_200,
                &mut driver,
                &mut pipeline,
                &mut bus,
            )
            .expect("epoch 3");
        assert_eq!(
            (r3.verified, r3.cracked, r3.xp_delta),
            (0, 0, 0),
            "epoch 3 re-captures and re-cracks nothing"
        );
        assert_eq!(
            *ledger_arc.lock().expect("ledger"),
            ledger_before,
            "no double-counting across epochs"
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
