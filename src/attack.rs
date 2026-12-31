//! Service-connector seam (PROJECT_PLAN §8.4; Ragnar `_execute_with_timeout`
//! pattern, clean-room): the watchdog-wrapped brute-force execution side of
//! the attack pipeline. The dispatch gate decides *whether* an attack may
//! run (arm/risk/scope/parent/port/rate/budget); this seam runs it — with
//! the catalog's own `timeout_s` as the hard watchdog budget — and reports
//! the typed outcome honestly.
//!
//! The seam mirrors the other injected drivers ([`crate::radio::RadioDriver`],
//! [`crate::join::JoinDriver`], [`crate::discovery::DiscoveryDriver`]): the
//! service connector is **injected** (host tests run a scripted fake; the
//! device binds real SSH/FTP/HTTP/SMB probes behind the same trait), and
//! every failure mode is fail-closed — a watchdog timeout or a dead worker
//! is an error, never a guessed crack.
//!
//! Secrets hygiene (§8.6): cracked credentials live in [`AttackOutcome`]
//! (the engine's books); they never ride bus events — events carry
//! host+service only (the `ServiceCracked` shape).

use std::collections::HashMap;
use std::fmt;
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;

use crate::catalog::Catalog;

/// Attack malfunction class — fail closed, never a guessed answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttackError {
    /// The service connector is not ready (driver error).
    Unavailable(String),
    /// The watchdog fired: the attempt exceeded its catalog budget. The
    /// worker is abandoned (its result discarded) — the caller sees a
    /// timeout, never a late crack. Device bindings hard-kill; the host
    /// watchdog detaches the pure-computation worker.
    Timeout,
    /// The input was refused before spending I/O (bad action, port that
    /// does not match the action's condition, bad wordlist).
    InvalidInput(String),
}

impl fmt::Display for AttackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttackError::Unavailable(r) => write!(f, "service connector unavailable: {r}"),
            AttackError::Timeout => write!(f, "watchdog fired: attempt exceeded budget"),
            AttackError::InvalidInput(r) => write!(f, "invalid attack input: {r}"),
        }
    }
}

impl std::error::Error for AttackError {}

/// The typed result of one brute-force attempt. `credential` is
/// `(user, password)` — present only on a crack (secrets hygiene: engine
/// books only, never bus events).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AttackOutcome {
    pub cracked: bool,
    pub credential: Option<(String, String)>,
    /// Credential attempts spent (connector-reported; bounded by the
    /// wordlist and the watchdog budget).
    pub attempts: u32,
}

/// The injected service connector — the attack-side analog of the other
/// driver seams. `Send` so the watchdog worker can own the locked handle.
pub trait ServiceConnector: Send {
    /// One brute-force attempt set. `wordlist` is the catalog-validated
    /// name (`small`/`medium`, ADR-0009 Zero-W resource ceiling); the
    /// binding picks the actual list. Fail-closed: `Err` is a malfunction.
    fn bruteforce(
        &mut self,
        host: &str,
        service: &str,
        port: u16,
        wordlist: &str,
    ) -> Result<AttackOutcome, AttackError>;
}

/// The watchdog (Ragnar `_execute_with_timeout`): run `f` under a hard
/// budget. Timeout or a dead worker = fail-closed `Err`; a result inside
/// the budget is returned as-is. The budget is wall-clock on the host and
/// the same catalog `timeout_s` the device enforces — one number, both
/// enforcement points.
pub fn with_watchdog<T>(
    budget: Duration,
    f: impl FnOnce() -> Result<T, AttackError> + Send + 'static,
) -> Result<T, AttackError>
where
    T: Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("wifikitty-watchdog".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .map_err(|e| AttackError::Unavailable(format!("watchdog thread: {e}")))?;
    match rx.recv_timeout(budget) {
        Ok(r) => r,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(AttackError::Timeout),
        // The worker died without answering (panic/abort): fail closed.
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(AttackError::Unavailable("watchdog worker died".into()))
        }
    }
}

/// Derive the service name from a bruteforce action id
/// (`attack.bruteforce_ssh` → `ssh`); `None` for anything else.
fn service_of(action_id: &str) -> Option<&str> {
    action_id
        .strip_prefix("attack.bruteforce_")
        .filter(|s| !s.is_empty())
}

/// Run one gated brute-force attack under the catalog's watchdog.
///
/// The gate has already validated the request; this is defense in depth —
/// the runner re-checks, fail-closed, that:
///
/// - the action exists and is a bruteforce action;
/// - `port` matches the action's port condition (verified input only);
/// - `wordlist` is one of the action's enum values.
///
/// It then spends exactly one watchdog-wrapped connector attempt with the
/// catalog's `timeout_s` budget (or an explicit override for tests).
pub fn run_bruteforce(
    catalog: &Catalog,
    connector: &std::sync::Arc<std::sync::Mutex<dyn ServiceConnector>>,
    action_id: &str,
    params: &HashMap<String, Value>,
    budget: Option<Duration>,
) -> Result<AttackOutcome, AttackError> {
    let spec = catalog
        .get(action_id)
        .ok_or_else(|| AttackError::InvalidInput(format!("unknown action {action_id}")))?;
    let service = service_of(action_id)
        .ok_or_else(|| {
            AttackError::InvalidInput(format!("{action_id} is not a bruteforce action"))
        })?
        .to_string();

    // Port condition: the request must carry the action's verified port.
    let port = params
        .get("port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| {
            AttackError::InvalidInput(format!("{action_id} request missing a valid port"))
        })?;
    if !spec.ports.is_empty() && !spec.ports.contains(&port) {
        return Err(AttackError::InvalidInput(format!(
            "port {port} does not match {} condition {:?}",
            action_id, spec.ports
        )));
    }

    // Wordlist: the gate validated it against the enum; re-check here so
    // a direct runner call can never smuggle an unlisted wordlist.
    let wordlist = params
        .get("wordlist")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AttackError::InvalidInput(format!("{action_id} request missing a wordlist"))
        })?;
    let wl_spec = spec
        .params
        .iter()
        .find(|p| p.name == "wordlist")
        .ok_or_else(|| {
            AttackError::InvalidInput(format!("{action_id} spec has no wordlist param"))
        })?;
    if !wl_spec.enum_values.is_empty() && !wl_spec.enum_values.iter().any(|v| v == wordlist) {
        return Err(AttackError::InvalidInput(format!(
            "wordlist `{wordlist}` not in {} enum {:?}",
            action_id, wl_spec.enum_values
        )));
    }

    let host = params
        .get("host")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AttackError::InvalidInput(format!("{action_id} request missing a host")))?
        .to_string();
    let budget = budget.unwrap_or_else(|| Duration::from_secs(spec.timeout_s));
    let wordlist = wordlist.to_string();
    // The worker owns its handle (Arc clone): the borrow never escapes
    // the call, and the mutex serializes concurrent attempts honestly.
    let connector = connector.clone();

    with_watchdog(budget, move || {
        connector
            .lock()
            .map_err(|e| AttackError::Unavailable(format!("service connector poisoned: {e}")))?
            .bruteforce(&host, &service, port, &wordlist)
    })
}

/// True when the action id is one of the cataloged bruteforce actions —
/// the engine's attack sweep uses this to keep the SERVICES table honest
/// against the generated catalog (contract below).
pub fn is_bruteforce_action(catalog: &Catalog, action_id: &str) -> bool {
    catalog
        .get(action_id)
        .is_some_and(|s| service_of(&s.id).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;
    use std::sync::{Arc, Mutex};

    fn catalog() -> Catalog {
        Catalog::load_generated().expect("generated catalog")
    }

    /// One connector call as seen by the connector: (host, service, port,
    /// wordlist). The shared log lets tests inspect the gated input shape
    /// even through the trait object.
    type Call = (String, String, u16, String);
    type CallLog = Arc<Mutex<Vec<Call>>>;

    /// Scripted connector: cracks a scripted set of (host, service) pairs,
    /// optionally slow (watchdog tests) or panicking (dead-worker tests).
    /// `calls` is shared so tests can inspect the gated input shape even
    /// through the trait object.
    #[derive(Clone)]
    struct FakeConnector {
        cracks: Vec<(String, String)>,
        delay: Duration,
        panic: bool,
        calls: CallLog,
    }

    impl FakeConnector {
        fn new(cracks: Vec<(&str, &str)>) -> Self {
            FakeConnector {
                cracks: cracks
                    .into_iter()
                    .map(|(h, s)| (h.to_string(), s.to_string()))
                    .collect(),
                delay: Duration::ZERO,
                panic: false,
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl ServiceConnector for FakeConnector {
        fn bruteforce(
            &mut self,
            host: &str,
            service: &str,
            port: u16,
            wordlist: &str,
        ) -> Result<AttackOutcome, AttackError> {
            self.calls.lock().expect("calls").push((
                host.into(),
                service.into(),
                port,
                wordlist.into(),
            ));
            if self.panic {
                panic!("connector malfunction");
            }
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }
            let cracked = self.cracks.iter().any(|(h, s)| h == host && s == service);
            Ok(AttackOutcome {
                cracked,
                credential: cracked.then(|| ("pi".to_string(), "wifikitty-demo".to_string())),
                attempts: 8,
            })
        }
    }

    fn params(host: &str, port: u64, wordlist: &str) -> HashMap<String, Value> {
        let mut m = HashMap::new();
        m.insert("host".into(), Value::String(host.into()));
        m.insert("port".into(), Value::from(port));
        m.insert("wordlist".into(), Value::String(wordlist.into()));
        m
    }

    /// The watchdog is fail-closed: a slow attempt times out (the caller
    /// never hangs, never sees a late crack), a dead worker is an error,
    /// and a fast attempt inside budget returns honestly.
    #[test]
    fn watchdog_is_fail_closed() {
        use std::sync::Arc;
        use std::time::Instant;
        // Slow connector + tight budget → Timeout.
        let mut slow = FakeConnector::new(vec![("10.0.0.52", "ssh")]);
        slow.delay = Duration::from_millis(300);
        let slow: Arc<Mutex<dyn ServiceConnector>> = Arc::new(Mutex::new(slow));
        let t = Instant::now();
        let r = run_bruteforce(
            &catalog(),
            &slow,
            "attack.bruteforce_ssh",
            &params("10.0.0.52", 22, "small"),
            Some(Duration::from_millis(50)),
        );
        assert!(matches!(r, Err(AttackError::Timeout)));
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "the caller returns at the budget, not at the attempt"
        );

        // Dead worker (panic) → fail closed, never a guessed crack.
        let mut panicky = FakeConnector::new(vec![("10.0.0.52", "ssh")]);
        panicky.panic = true;
        let panicky: Arc<Mutex<dyn ServiceConnector>> = Arc::new(Mutex::new(panicky));
        let r = run_bruteforce(
            &catalog(),
            &panicky,
            "attack.bruteforce_ssh",
            &params("10.0.0.52", 22, "small"),
            Some(Duration::from_secs(5)),
        );
        assert!(matches!(r, Err(AttackError::Unavailable(_))));

        // Fast connector inside budget → the honest outcome, credentials
        // in the books (outcome), attempts reported.
        let fast: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(FakeConnector::new(vec![("10.0.0.52", "ssh")])));
        let ok = run_bruteforce(
            &catalog(),
            &fast,
            "attack.bruteforce_ssh",
            &params("10.0.0.52", 22, "small"),
            None,
        )
        .expect("fast attempt ok");
        assert!(ok.cracked);
        assert_eq!(ok.credential.as_ref().unwrap().0, "pi");
        assert_eq!(ok.attempts, 8);

        // A miss is a miss: not-cracked targets report honestly (no
        // credential, no invented success).
        let fast2: Arc<Mutex<dyn ServiceConnector>> =
            Arc::new(Mutex::new(FakeConnector::new(vec![])));
        let miss = run_bruteforce(
            &catalog(),
            &fast2,
            "attack.bruteforce_ssh",
            &params("10.0.0.20", 22, "small"),
            None,
        )
        .expect("fast attempt ok");
        assert!(!miss.cracked);
        assert!(miss.credential.is_none());
    }

    /// Input contract: the runner re-checks the gate's work, fail-closed —
    /// a port that does not match the action's condition, an unlisted
    /// wordlist, or a non-bruteforce action is refused *before* any I/O.
    #[test]
    fn runner_refuses_bad_inputs_before_io() {
        let cat = catalog();
        let inner = FakeConnector::new(vec![("10.0.0.52", "ssh")]);
        let calls = inner.calls.clone();
        let conn: Arc<Mutex<dyn ServiceConnector>> = Arc::new(Mutex::new(inner));

        // Wrong port for the action's condition (ssh requires 22).
        let r = run_bruteforce(
            &cat,
            &conn,
            "attack.bruteforce_ssh",
            &params("10.0.0.52", 23, "small"),
            None,
        );
        assert!(matches!(r, Err(AttackError::InvalidInput(_))));

        // Unlisted wordlist (enum: small/medium).
        let r = run_bruteforce(
            &cat,
            &conn,
            "attack.bruteforce_ssh",
            &params("10.0.0.52", 22, "gigantic"),
            None,
        );
        assert!(matches!(r, Err(AttackError::InvalidInput(_))));

        // Not a bruteforce action / unknown action.
        let r = run_bruteforce(
            &cat,
            &conn,
            "attack.exfil_file",
            &params("10.0.0.52", 22, "small"),
            None,
        );
        assert!(matches!(r, Err(AttackError::InvalidInput(_))));
        let r = run_bruteforce(
            &cat,
            &conn,
            "attack.nope",
            &params("10.0.0.52", 22, "small"),
            None,
        );
        assert!(matches!(r, Err(AttackError::InvalidInput(_))));

        assert!(
            calls.lock().expect("calls").is_empty(),
            "refusals spend no connector I/O"
        );

        // The correct input reaches the connector with the gated shape.
        let ok = run_bruteforce(
            &cat,
            &conn,
            "attack.bruteforce_ssh",
            &params("10.0.0.52", 22, "small"),
            None,
        )
        .expect("ok");
        assert!(ok.cracked);
        assert_eq!(
            calls.lock().expect("calls").as_slice(),
            &[(
                "10.0.0.52".to_string(),
                "ssh".to_string(),
                22u16,
                "small".to_string()
            )]
        );
    }

    /// Catalog→runner contract: every bruteforce action in the generated
    /// catalog carries a port condition, a wordlist enum, and a sane
    /// watchdog budget — the numbers the runner enforces are the numbers
    /// codegen produced (one implementation shared with the device).
    #[test]
    fn catalog_bruteforce_specs_are_runner_ready() {
        let cat = catalog();
        let mut n = 0;
        for spec in &cat.actions {
            if !spec.id.starts_with("attack.bruteforce_") {
                continue;
            }
            n += 1;
            assert!(is_bruteforce_action(&cat, &spec.id));
            assert!(
                !spec.ports.is_empty(),
                "{} must carry a port condition",
                spec.id
            );
            assert!(
                (1..=3600).contains(&spec.timeout_s),
                "{} watchdog budget out of range: {}",
                spec.id,
                spec.timeout_s
            );
            let wl = spec
                .params
                .iter()
                .find(|p| p.name == "wordlist")
                .unwrap_or_else(|| panic!("{} has no wordlist param", spec.id));
            assert!(
                wl.enum_values.contains(&"small".to_string()),
                "{} wordlist enum must include `small`",
                spec.id
            );
            assert_eq!(
                spec.parent.as_deref(),
                Some("attack.identify_services"),
                "{} must stay a gated child of identify",
                spec.id
            );
        }
        assert_eq!(n, 6, "the parity set: ssh/ftp/smb/telnet/rdp/sql");
    }

    /// The task's contract chain (verification policy §7): identify
    /// output → parent/child gating → attack inputs → crack → exfil
    /// child. Each hop consumes exactly what the previous hop produced:
    /// the verified scan output is the port-condition input, the identify
    /// success unlocks the brute-force child per target, the gated
    /// request shape is what the runner spends, and the crack success
    /// unlocks the exfil child (any-of parents, exfil arm).
    #[test]
    fn identify_to_parent_gating_to_attack_inputs_to_exfil() {
        use crate::discovery::DiscoveredHost;
        use crate::dispatch::{
            check, Decision, DispatchRequest, DispatchState, RetryPolicy, ScopePolicy,
        };
        use crate::sim::{parity_arms, DEMO_NOW_EPOCH_S};

        let t0 = DEMO_NOW_EPOCH_S;
        let cat = catalog();
        let arms = parity_arms(); // join_attack + exfil armed
        let scope = ScopePolicy::default();
        let retry = RetryPolicy::default();
        let mut state = DispatchState::default();

        // Identify output (the discovery seam's shape): verified ports +
        // probe-identified services for the crack target.
        let identified = DiscoveredHost {
            ip: "10.0.0.52".into(),
            mac: None,
            open_ports: vec![22, 23],
            services: vec!["ssh".into(), "telnet".into()],
        };
        let ssh_params: HashMap<String, Value> = {
            let mut m = HashMap::new();
            m.insert("host".into(), Value::String("10.0.0.52".into()));
            m.insert("port".into(), Value::from(22u64));
            m.insert("wordlist".into(), Value::String("small".into()));
            m
        };
        let ssh_req = || DispatchRequest {
            action_id: "attack.bruteforce_ssh",
            params: ssh_params.clone(),
            ssid: None,
            rssi: None,
            open_ports: Some(&identified.open_ports),
        };

        // 1. Parent gate: the child is denied until identify succeeded
        //    *for this target* — even with verified port state.
        let denied = check(
            &cat,
            &arms,
            &scope,
            &retry,
            &mut state,
            ssh_req(),
            t0,
            30,
            1_000,
        );
        assert!(
            matches!(denied, Decision::Denied(ref r) if r.contains("has not succeeded")),
            "parent gate holds before identify: {denied:?}"
        );

        // 2. Identify success unlocks the child (per-target parent).
        state.note_success("attack.identify_services", "10.0.0.52", t0);
        let allowed = check(
            &cat,
            &arms,
            &scope,
            &retry,
            &mut state,
            ssh_req(),
            t0,
            30,
            1_000,
        );
        assert_eq!(allowed, Decision::Allowed, "identify unlocks the child");

        // 3. The runner spends the gated input shape and cracks honestly.
        let inner = FakeConnector::new(vec![("10.0.0.52", "ssh")]);
        let conn: Arc<Mutex<dyn ServiceConnector>> = Arc::new(Mutex::new(inner));
        let outcome = run_bruteforce(&cat, &conn, "attack.bruteforce_ssh", &ssh_params, None)
            .expect("gated attack runs");
        assert!(outcome.cracked);
        assert_eq!(
            outcome.credential.as_ref().map(|c| c.0.as_str()),
            Some("pi"),
            "credentials live in the books, not the bus"
        );

        // 4. The crack success unlocks the exfil child (any-of parents).
        state.note_success("attack.bruteforce_ssh", "10.0.0.52", t0);
        let mut exfil_params: HashMap<String, Value> = HashMap::new();
        exfil_params.insert("host".into(), Value::String("10.0.0.52".into()));
        exfil_params.insert(
            "path".into(),
            Value::String("/loot/data_stolen/ssh@10.0.0.52".into()),
        );
        exfil_params.insert("max_bytes".into(), Value::from(1_048_576u64));
        let exfil = check(
            &cat,
            &arms,
            &scope,
            &retry,
            &mut state,
            DispatchRequest {
                action_id: "attack.exfil_file",
                params: exfil_params,
                ssid: None,
                rssi: None,
                open_ports: None,
            },
            t0,
            30,
            1_000,
        );
        assert_eq!(exfil, Decision::Allowed, "any crack unlocks exfil");

        // 5. A target with no crack stays gated: identify alone is not a
        //    credential — exfil's any-of parents are all bruteforces.
        let mut state2 = DispatchState::default();
        state2.note_success("attack.identify_services", "10.0.0.20", t0);
        let mut exfil2: HashMap<String, Value> = HashMap::new();
        exfil2.insert("host".into(), Value::String("10.0.0.20".into()));
        exfil2.insert("path".into(), Value::String("/loot/data_stolen/x".into()));
        exfil2.insert("max_bytes".into(), Value::from(1024u64));
        let denied2 = check(
            &cat,
            &arms,
            &scope,
            &retry,
            &mut state2,
            DispatchRequest {
                action_id: "attack.exfil_file",
                params: exfil2,
                ssid: None,
                rssi: None,
                open_ports: None,
            },
            t0,
            30,
            1_000,
        );
        assert!(
            matches!(denied2, Decision::Denied(_)),
            "identify alone must not unlock exfil: {denied2:?}"
        );
    }
}
