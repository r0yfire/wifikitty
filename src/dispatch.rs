//! Single validated dispatch path (ADR-0002).
//!
//! Order of checks — every action goes through exactly one gate:
//! schema (params types/ranges/enums/control-chars) → arm → parent gating
//! (per target host) → target conditions (port-condition fail-closed, host
//! blacklist) → retry cooldown → scope (SSID allow/deny, RSSI floor) → rate
//! limit → daily budget.
//!
//! Pure functions over injectable state and an explicit clock argument, so
//! the entire safety policy is host-testable and deterministic (no hardware,
//! no wall-clock dependence in tests).

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::catalog::{Catalog, ParamType, RiskTier};

/// Risk tier assumed for anything not explicitly declared. Stricter than
/// FlipperAgent's default-MEDIUM: on a buttonless device nobody is watching.
pub const UNKNOWN_RISK: RiskTier = RiskTier::High;

/// Sliding-window length for per-action rate limits, seconds.
pub const RATE_WINDOW_S: u64 = 60;

const DAY_S: u64 = 86_400;

/// Default-off arms (ADR-0002). An action with `arm_required = Some(a)`
/// only dispatches when `a` is present here.
#[derive(Debug, Clone, Default)]
pub struct Arms {
    pub armed: HashSet<String>,
}

impl Arms {
    pub fn new<I: IntoIterator<Item = String>>(names: I) -> Self {
        Arms {
            armed: names.into_iter().collect(),
        }
    }

    pub fn is_armed(&self, arm: &str) -> bool {
        self.armed.contains(arm)
    }
}

/// Provisioning-time scope policy (ADR-0002 §4).
#[derive(Debug, Clone, Default)]
pub struct ScopePolicy {
    /// Empty = no restriction.
    pub allow_ssid: Vec<String>,
    pub deny_ssid: Vec<String>,
    pub rssi_min: Option<i16>,
    /// Target hosts excluded from every dispatch (Bjorn ip/mac blacklist
    /// pattern, promoted to provisioning-time policy).
    pub deny_hosts: Vec<String>,
}

/// Outcome-aware retry cooldowns (Bjorn pattern: `failed_retry_delay` /
/// `success_retry_delay` bookkeeping, the "battery" per (action, target)).
/// Pure policy evaluated against the injected clock.
#[derive(Debug, Clone, PartialEq)]
pub struct RetryPolicy {
    pub enabled: bool,
    /// Cooldown before a failed (action, target) may be retried.
    pub failed_cooldown_s: u64,
    /// Optional cooldown after a success (re-attack suppression). `None`
    /// = successful targets stay attackable (subject to rate limits).
    pub success_cooldown_s: Option<u64>,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            enabled: true,
            failed_cooldown_s: 600,
            success_cooldown_s: None,
        }
    }
}

/// Mutable dispatch bookkeeping. Keyed per action; windows reset by the
/// injected clock, never by wall time. Serde-typed (§8.8): the enforcement
/// bookkeeping — daily budgets, rate windows, parent-gating successes,
/// retry cooldowns — is durable across restarts, so a reboot never
/// resets a budget or short-circuits a cooldown on a buttonless device.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DispatchState {
    /// action_id -> (window_start_epoch_s, count_in_window)
    pub rate_windows: HashMap<String, (u64, u32)>,
    /// action_id -> (day_epoch, count_today)
    pub daily_counts: HashMap<String, (u64, u32)>,
    /// action_id -> set of targets it has succeeded on. Per-target parent
    /// gating (Bjorn `b_parent` pattern): a child unlocks only for targets
    /// its parent succeeded on. The empty-string target is a *global*
    /// success — used by parents that are not host-scoped (e.g. network
    /// scans), and by callers that do not track hosts.
    pub parent_success: HashMap<String, HashSet<String>>,
    /// (action_id, target) -> (succeeded, epoch_s of last outcome).
    /// Drives retry-cooldown checks; written via note_success/note_failure.
    pub attempts: HashMap<(String, String), (bool, u64)>,
}

/// Serialization (§8.8 durability): JSON object keys must be strings, so
/// the `(action, target)`-keyed attempt/cooldown book rides the wire as a
/// list of 4-tuples; every other book is a string-keyed map and rides
/// natively. The shape is part of `DISPATCH_STATE_VERSION`.
impl Serialize for DispatchState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("DispatchState", 4)?;
        st.serialize_field("rate_windows", &self.rate_windows)?;
        st.serialize_field("daily_counts", &self.daily_counts)?;
        st.serialize_field("parent_success", &self.parent_success)?;
        let attempts: Vec<(&str, &str, bool, u64)> = self
            .attempts
            .iter()
            .map(|((a, t), (ok, epoch))| (a.as_str(), t.as_str(), *ok, *epoch))
            .collect();
        st.serialize_field("attempts", &attempts)?;
        st.end()
    }
}

impl<'de> Deserialize<'de> for DispatchState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Doc {
            #[serde(default)]
            rate_windows: HashMap<String, (u64, u32)>,
            #[serde(default)]
            daily_counts: HashMap<String, (u64, u32)>,
            #[serde(default)]
            parent_success: HashMap<String, HashSet<String>>,
            #[serde(default)]
            attempts: Vec<(String, String, bool, u64)>,
        }
        let doc = Doc::deserialize(deserializer)?;
        Ok(DispatchState {
            rate_windows: doc.rate_windows,
            daily_counts: doc.daily_counts,
            parent_success: doc.parent_success,
            attempts: doc
                .attempts
                .into_iter()
                .map(|(a, t, ok, epoch)| ((a, t), (ok, epoch)))
                .collect(),
        })
    }
}

impl DispatchState {
    /// Record a successful action so gated children unlock for `target`.
    pub fn note_success(&mut self, action_id: &str, target: &str, now_epoch_s: u64) {
        self.parent_success
            .entry(action_id.to_string())
            .or_default()
            .insert(target.to_string());
        self.attempts.insert(
            (action_id.to_string(), target.to_string()),
            (true, now_epoch_s),
        );
    }

    /// Record a failed attempt so the retry cooldown applies to `target`.
    pub fn note_failure(&mut self, action_id: &str, target: &str, now_epoch_s: u64) {
        self.attempts.insert(
            (action_id.to_string(), target.to_string()),
            (false, now_epoch_s),
        );
    }

    /// Has `parent` succeeded for `target` (or globally via the "" target)?
    fn parent_succeeded(&self, parent: &str, target: &str) -> bool {
        self.parent_success
            .get(parent)
            .is_some_and(|targets| targets.contains(target) || targets.contains(""))
    }
}

/// Target key for per-target gating: the `host` param when present, else
/// the global target "".
fn target_of(params: &HashMap<String, serde_json::Value>) -> &str {
    params.get("host").and_then(|v| v.as_str()).unwrap_or("")
}

#[derive(Debug, Clone)]
pub struct DispatchRequest<'a> {
    pub action_id: &'a str,
    pub params: HashMap<String, serde_json::Value>,
    pub ssid: Option<&'a str>,
    pub rssi: Option<i16>,
    /// Ports verified open on the target by a scan/identify pass. `None`
    /// means unverified — actions with a port condition then fail closed.
    pub open_ports: Option<&'a [u16]>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    Denied(String),
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allowed)
    }
}

/// The one and only gate. On [`Decision::Allowed`] the per-action rate and
/// daily counters have been incremented; callers invoke the action and then
/// report the outcome via [`DispatchState::note_success`] /
/// [`DispatchState::note_failure`].
#[allow(clippy::too_many_arguments)]
pub fn check(
    catalog: &Catalog,
    arms: &Arms,
    scope: &ScopePolicy,
    retry: &RetryPolicy,
    state: &mut DispatchState,
    req: DispatchRequest<'_>,
    now_epoch_s: u64,
    rate_limit_per_min: u32,
    daily_budget: u32,
) -> Decision {
    // 1. Schema: action exists; params typed/ranged/enum'd; no undeclared
    //    params and no control characters (triclops P0 smuggling lesson).
    let spec = match catalog.get(req.action_id) {
        Some(s) => s,
        None => return Decision::Denied(format!("unknown action {}", req.action_id)),
    };
    if let Err(e) = validate_params(spec, &req.params) {
        return Decision::Denied(e);
    }
    let target = target_of(&req.params);

    // 2. Arm (default-off capability arming, wifi-sapper ADR-0029 model).
    if let Some(arm) = &spec.arm_required {
        if !arms.is_armed(arm) {
            return Decision::Denied(format!(
                "action {} requires arm `{}` (default-off)",
                spec.id, arm
            ));
        }
    }

    // 3. Parent gating (Bjorn b_parent pattern, per target host). A child
    //    is unlocked when its single `parent` — or ANY id in its `parents`
    //    any-of list — has succeeded for this target (or globally).
    if let Some(parent) = &spec.parent {
        if !state.parent_succeeded(parent, target) {
            return Decision::Denied(format!(
                "action {} gated: parent `{}` has not succeeded for target `{}`",
                spec.id, parent, target
            ));
        }
    }
    if !spec.parents.is_empty()
        && !spec
            .parents
            .iter()
            .any(|p| state.parent_succeeded(p, target))
    {
        return Decision::Denied(format!(
            "action {} gated: no parent in {:?} succeeded for target `{}`",
            spec.id, spec.parents, target
        ));
    }

    // 4a. Port-condition gating (Bjorn port-match pattern), fail-closed:
    //     an action that declares required ports only dispatches when the
    //     target's verified open ports include at least one of them.
    if !spec.ports.is_empty() {
        match req.open_ports {
            None => {
                return Decision::Denied(format!(
                    "action {} requires port condition {:?} but target port state is unverified (fail-closed)",
                    spec.id, spec.ports
                ));
            }
            Some(open) if !spec.ports.iter().any(|p| open.contains(p)) => {
                return Decision::Denied(format!(
                    "action {} port condition {:?} not met on target `{}` (open: {:?})",
                    spec.id, spec.ports, target, open
                ));
            }
            Some(_) => {}
        }
    }

    // 4b. Host blacklist (Bjorn ip_scan_blacklist pattern, as policy).
    if !target.is_empty() && scope.deny_hosts.iter().any(|d| d == target) {
        return Decision::Denied(format!("target `{target}` is blacklisted"));
    }

    // 5. Retry cooldowns (outcome-aware; Bjorn failed/success retry delays).
    if retry.enabled {
        if let Some((succeeded, last)) = state.attempts.get(&(spec.id.clone(), target.to_string()))
        {
            let cooldown = if *succeeded {
                retry.success_cooldown_s
            } else {
                Some(retry.failed_cooldown_s)
            };
            if let Some(c) = cooldown {
                if now_epoch_s < last.saturating_add(c) {
                    return Decision::Denied(format!(
                        "action {} on target `{}` in cooldown: {}s after {}",
                        spec.id,
                        target,
                        c.saturating_sub(now_epoch_s.saturating_sub(*last)),
                        if *succeeded { "success" } else { "failure" }
                    ));
                }
            }
        }
    }

    // 6. Scope: SSID allow/deny lists, RSSI floor.
    if let Some(ssid) = req.ssid {
        if !scope.allow_ssid.is_empty() && !scope.allow_ssid.iter().any(|a| a == ssid) {
            return Decision::Denied(format!("ssid `{ssid}` not in allow list"));
        }
        if scope.deny_ssid.iter().any(|d| d == ssid) {
            return Decision::Denied(format!("ssid `{ssid}` is denied"));
        }
    }
    if let (Some(floor), Some(rssi)) = (scope.rssi_min, req.rssi) {
        if rssi < floor {
            return Decision::Denied(format!("rssi {rssi} below floor {floor}"));
        }
    }

    // 7. Rate limit (per-minute window) + daily transmit budget.
    let minute = now_epoch_s / RATE_WINDOW_S;
    let entry = state
        .rate_windows
        .entry(spec.id.clone())
        .or_insert((minute, 0));
    if entry.0 != minute {
        entry.0 = minute;
        entry.1 = 0;
    }
    if entry.1 >= rate_limit_per_min {
        return Decision::Denied(format!(
            "action {} rate limit {rate_limit_per_min}/min hit",
            spec.id
        ));
    }
    let day = now_epoch_s / DAY_S;
    let dentry = state
        .daily_counts
        .entry(spec.id.clone())
        .or_insert((day, 0));
    if dentry.0 != day {
        dentry.0 = day;
        dentry.1 = 0;
    }
    if dentry.1 >= daily_budget {
        return Decision::Denied(format!(
            "action {} daily budget {daily_budget} hit",
            spec.id
        ));
    }
    entry.1 += 1;
    dentry.1 += 1;
    Decision::Allowed
}

/// Param validation against the generated spec: required-ness, JSON types,
/// numeric ranges, enum membership, control-char rejection, and rejection of
/// undeclared params (nothing may smuggle past the schema).
fn validate_params(
    spec: &crate::catalog::ActionSpec,
    params: &HashMap<String, serde_json::Value>,
) -> Result<(), String> {
    for key in params.keys() {
        if !spec.params.iter().any(|p| &p.name == key) {
            return Err(format!(
                "action {} has undeclared param `{key}` (smuggling guard)",
                spec.id
            ));
        }
    }
    for p in &spec.params {
        let value = match params.get(&p.name) {
            None => {
                if p.required {
                    return Err(format!(
                        "action {} missing required param `{}`",
                        spec.id, p.name
                    ));
                }
                continue;
            }
            Some(v) => v,
        };
        check_value(spec, p, value)?;
    }
    Ok(())
}

fn check_value(
    spec: &crate::catalog::ActionSpec,
    p: &crate::catalog::ActionParam,
    v: &serde_json::Value,
) -> Result<(), String> {
    let bad = |msg: String| Err(format!("action {} param `{}`: {msg}", spec.id, p.name));
    match p.param_type {
        ParamType::String => {
            let s = v.as_str().ok_or_else(|| "expects string".to_string())?;
            if s.chars().any(|c| c.is_control()) {
                return bad("string contains control characters".into());
            }
        }
        ParamType::Int => {
            let n = v.as_i64().ok_or_else(|| "expects int".to_string())?;
            check_range(spec, p, n as f64)?;
        }
        ParamType::Float => {
            let n = v.as_f64().ok_or_else(|| "expects number".to_string())?;
            check_range(spec, p, n)?;
        }
        ParamType::Bool => {
            v.as_bool().ok_or_else(|| "expects bool".to_string())?;
        }
        ParamType::Enum => {
            let s = v.as_str().ok_or_else(|| "expects string".to_string())?;
            if !p.enum_values.iter().any(|e| e == s) {
                return bad(format!("value `{s}` not in enum {:?}", p.enum_values));
            }
        }
    }
    Ok(())
}

fn check_range(
    spec: &crate::catalog::ActionSpec,
    p: &crate::catalog::ActionParam,
    n: f64,
) -> Result<(), String> {
    if let Some(min) = p.min {
        if n < min {
            return Err(format!(
                "action {} param `{}`: {n} < min {min}",
                spec.id, p.name
            ));
        }
    }
    if let Some(max) = p.max {
        if n > max {
            return Err(format!(
                "action {} param `{}`: {n} > max {max}",
                spec.id, p.name
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{ActionSpec, Catalog};
    use serde_json::json;

    const NOW: u64 = 1_700_000_000;

    fn catalog_with(action: ActionSpec) -> Catalog {
        Catalog {
            schema_version: "0".into(),
            actions: vec![action],
        }
    }

    fn no_retry() -> RetryPolicy {
        RetryPolicy {
            enabled: false,
            ..RetryPolicy::default()
        }
    }

    fn brute_spec() -> ActionSpec {
        serde_json::from_value(json!({
            "id": "attack.bruteforce_ssh",
            "version": "0.1.0",
            "description": "ssh brute force",
            "risk_tier": "high",
            "arm_required": "join_attack",
            "parent": "attack.identify_services",
            "timeout_s": 120,
            "params": [
                {"name": "host", "type": "string", "required": true},
                {"name": "port", "type": "int", "required": true, "min": 1, "max": 65535},
                {"name": "wordlist", "type": "enum", "required": true,
                 "enum_values": ["small", "medium"]}
            ]
        }))
        .expect("fixture")
    }

    fn port_spec() -> ActionSpec {
        serde_json::from_value(json!({
            "id": "attack.bruteforce_ssh",
            "version": "0.1.0",
            "description": "ssh brute force",
            "risk_tier": "high",
            "arm_required": "join_attack",
            "parent": "attack.identify_services",
            "ports": [22],
            "timeout_s": 120,
            "params": [
                {"name": "host", "type": "string", "required": true},
                {"name": "port", "type": "int", "required": true, "min": 1, "max": 65535},
                {"name": "wordlist", "type": "enum", "required": true,
                 "enum_values": ["small", "medium"]}
            ]
        }))
        .expect("fixture")
    }

    fn req<'a>(params: serde_json::Value) -> DispatchRequest<'a> {
        DispatchRequest {
            action_id: "attack.bruteforce_ssh",
            params: serde_json::from_value(params).expect("params"),
            ssid: None,
            rssi: None,
            open_ports: None,
        }
    }

    fn armed() -> Arms {
        Arms::new(["join_attack".to_string()])
    }

    #[test]
    fn unarmed_action_denied() {
        let catalog = catalog_with(brute_spec());
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "", NOW);
        let d = check(
            &catalog,
            &Arms::default(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(json!({"host": "10.0.0.5", "port": 22, "wordlist": "small"})),
            NOW,
            10,
            100,
        );
        assert!(!d.is_allowed());
        assert!(format!("{d:?}").contains("requires arm"));
    }

    #[test]
    fn parent_gate_then_success_unlocks() {
        let catalog = catalog_with(brute_spec());
        let mut state = DispatchState::default();
        let params = json!({"host": "10.0.0.5", "port": 22, "wordlist": "small"});
        let denied = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(params.clone()),
            NOW,
            10,
            100,
        );
        assert!(!denied.is_allowed());
        // Global parent success ("") unlocks children for any target.
        state.note_success("attack.identify_services", "", NOW);
        let allowed = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(params),
            NOW + 1,
            10,
            100,
        );
        assert!(allowed.is_allowed());
    }

    #[test]
    fn parent_gating_is_per_target() {
        let catalog = catalog_with(brute_spec());
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "10.0.0.5", NOW);
        // Same action, different host: parent has NOT succeeded there.
        let other = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(json!({"host": "10.0.0.6", "port": 22, "wordlist": "small"})),
            NOW,
            10,
            100,
        );
        assert!(!other.is_allowed());
        assert!(format!("{other:?}").contains("has not succeeded"));
        // The host the parent succeeded on passes the gate.
        let same = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(json!({"host": "10.0.0.5", "port": 22, "wordlist": "small"})),
            NOW + 1,
            10,
            100,
        );
        assert!(same.is_allowed());
    }

    #[test]
    fn undeclared_param_and_control_chars_rejected() {
        let catalog = catalog_with(brute_spec());
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "", NOW);
        let smuggle = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(json!({"host": "10.0.0.5", "port": 22, "wordlist": "small",
                       "extra": "oops"})),
            NOW,
            10,
            100,
        );
        assert!(!smuggle.is_allowed());
        assert!(format!("{smuggle:?}").contains("undeclared"));
        let control = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(json!({"host": "10.0.0.5\nrm -rf", "port": 22, "wordlist": "small"})),
            NOW,
            10,
            100,
        );
        assert!(!control.is_allowed());
    }

    #[test]
    fn range_and_enum_enforced() {
        let catalog = catalog_with(brute_spec());
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "", NOW);
        let bad_port = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(json!({"host": "h", "port": 99999, "wordlist": "small"})),
            NOW,
            10,
            100,
        );
        assert!(!bad_port.is_allowed());
        let bad_enum = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(json!({"host": "h", "port": 22, "wordlist": "huge"})),
            NOW,
            10,
            100,
        );
        assert!(!bad_enum.is_allowed());
    }

    #[test]
    fn scope_and_rssi_floor() {
        let catalog = catalog_with(brute_spec());
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "", NOW);
        let scope = ScopePolicy {
            allow_ssid: vec!["home".into()],
            deny_ssid: vec![],
            rssi_min: Some(-70),
            deny_hosts: vec![],
        };
        let mut r = req(json!({"host": "h", "port": 22, "wordlist": "small"}));
        r.ssid = Some("work");
        assert!(!check(
            &catalog,
            &armed(),
            &scope,
            &no_retry(),
            &mut state,
            r.clone(),
            0,
            10,
            100
        )
        .is_allowed());
        r.ssid = Some("home");
        r.rssi = Some(-80);
        assert!(!check(
            &catalog,
            &armed(),
            &scope,
            &no_retry(),
            &mut state,
            r,
            0,
            10,
            100
        )
        .is_allowed());
    }

    #[test]
    fn rate_limit_and_daily_budget() {
        let catalog = catalog_with(brute_spec());
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "", NOW);
        let params = json!({"host": "h", "port": 22, "wordlist": "small"});
        // Limit is 2/min: the first two calls are allowed...
        for i in 0..2u64 {
            let d = check(
                &catalog,
                &armed(),
                &ScopePolicy::default(),
                &no_retry(),
                &mut state,
                req(params.clone()),
                NOW + i,
                2,
                100,
            );
            assert!(d.is_allowed(), "call {i} should be allowed");
        }
        // ...the third within the same window is denied.
        let d = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(params),
            NOW + 3,
            2,
            100,
        );
        assert!(!d.is_allowed());
        assert!(format!("{d:?}").contains("rate limit"));
    }

    #[test]
    fn port_condition_fail_closed() {
        let catalog = catalog_with(port_spec());
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "", NOW);
        // Unverified port state: fail closed.
        let unverified = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(json!({"host": "h", "port": 22, "wordlist": "small"})),
            NOW,
            10,
            100,
        );
        assert!(!unverified.is_allowed());
        assert!(format!("{unverified:?}").contains("fail-closed"));
        // Verified ports without 22: denied (Bjorn port-match semantics).
        let closed = {
            let mut r = req(json!({"host": "h", "port": 22, "wordlist": "small"}));
            r.open_ports = Some(&[80, 443]);
            check(
                &catalog,
                &armed(),
                &ScopePolicy::default(),
                &no_retry(),
                &mut state,
                r,
                NOW + 1,
                10,
                100,
            )
        };
        assert!(!closed.is_allowed());
        assert!(format!("{closed:?}").contains("port condition"));
        // Verified open 22: allowed.
        let open = {
            let mut r = req(json!({"host": "h", "port": 22, "wordlist": "small"}));
            r.open_ports = Some(&[22, 80]);
            check(
                &catalog,
                &armed(),
                &ScopePolicy::default(),
                &no_retry(),
                &mut state,
                r,
                NOW + 2,
                10,
                100,
            )
        };
        assert!(open.is_allowed());
    }

    #[test]
    fn blacklist_denies_target() {
        let catalog = catalog_with(brute_spec());
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "", NOW);
        let scope = ScopePolicy {
            deny_hosts: vec!["10.0.0.9".into()],
            ..ScopePolicy::default()
        };
        let d = check(
            &catalog,
            &armed(),
            &scope,
            &no_retry(),
            &mut state,
            req(json!({"host": "10.0.0.9", "port": 22, "wordlist": "small"})),
            NOW,
            10,
            100,
        );
        assert!(!d.is_allowed());
        assert!(format!("{d:?}").contains("blacklisted"));
    }

    #[test]
    fn retry_cooldown_after_failure() {
        let catalog = catalog_with(brute_spec());
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "", NOW);
        let params = json!({"host": "h", "port": 22, "wordlist": "small"});
        let retry = RetryPolicy::default(); // enabled, 600s failed cooldown
        state.note_failure("attack.bruteforce_ssh", "h", NOW);
        let immediate = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &retry,
            &mut state,
            req(params.clone()),
            NOW + 599,
            10,
            100,
        );
        assert!(!immediate.is_allowed());
        assert!(format!("{immediate:?}").contains("cooldown"));
        let after = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &retry,
            &mut state,
            req(params),
            NOW + 600,
            10,
            100,
        );
        assert!(after.is_allowed());
    }

    #[test]
    fn success_cooldown_when_configured() {
        let catalog = catalog_with(brute_spec());
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "", NOW);
        let retry = RetryPolicy {
            success_cooldown_s: Some(900),
            ..RetryPolicy::default()
        };
        state.note_success("attack.bruteforce_ssh", "h", NOW);
        let d = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &retry,
            &mut state,
            req(json!({"host": "h", "port": 22, "wordlist": "small"})),
            NOW + 899,
            10,
            100,
        );
        assert!(!d.is_allowed());
        assert!(format!("{d:?}").contains("cooldown"));
        let later = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &retry,
            &mut state,
            req(json!({"host": "h", "port": 22, "wordlist": "small"})),
            NOW + 900,
            10,
            100,
        );
        assert!(later.is_allowed());
    }

    /// The enforcement bookkeeping is serde-typed (§8.8 durability): a
    /// full state — rate windows, daily counts, per-target parent gating
    /// successes, and the (action, target) tuple-keyed attempt/cooldown
    /// map — round-trips through JSON with every decision unchanged.
    #[test]
    fn dispatch_state_round_trips_through_json() {
        let mut state = DispatchState::default();
        state.note_success("attack.identify_services", "10.0.0.5", NOW);
        state.note_success("attack.identify_services", "", NOW);
        state.note_failure("attack.bruteforce_ssh", "10.0.0.5", NOW);
        // Consume one rate/daily slot through the real gate so the
        // counters are non-trivial in the round-trip.
        let catalog = catalog_with(brute_spec());
        let allowed = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &no_retry(),
            &mut state,
            req(json!({"host": "10.0.0.5", "port": 22, "wordlist": "small"})),
            NOW,
            10,
            100,
        );
        assert!(allowed.is_allowed());

        let json_str = serde_json::to_string(&state).expect("serialize");
        let loaded: DispatchState = serde_json::from_str(&json_str).expect("deserialize");
        assert_eq!(loaded, state, "every book survives the round-trip");

        // The reloaded state enforces identically: the cooldown still
        // holds the failed target, the parent success still unlocks the
        // gate for the identified host.
        let mut state2 = loaded;
        let denied = check(
            &catalog,
            &armed(),
            &ScopePolicy::default(),
            &RetryPolicy::default(),
            &mut state2,
            req(json!({"host": "10.0.0.5", "port": 22, "wordlist": "small"})),
            NOW + 599,
            10,
            100,
        );
        assert!(!denied.is_allowed());
        assert!(format!("{denied:?}").contains("cooldown"));
    }
}
