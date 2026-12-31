//! wifikitty CLI — M0 skeleton + M1 capture engine + M2 reward loop + M3-first engine demo.
//!
//! `wifikitty sim`      run the hardware-free scripted hunt (JSONL events)
//! `wifikitty capture`  run the M1 headless capture engine across epochs,
//!                      with a simulated reboot resumed from disk (§9-M1)
//! `wifikitty reward`   run the M2 reward loop end-to-end: capture →
//!                      submit → crack (local fake backend) → reward →
//!                      measurable strategy shift; pet XP self-checked (§9-M2)
//! `wifikitty engine`   run the orchestrator loop over the fake network
//! `wifikitty lab`      §9-M3 exit: the unattended autonomous hunt —
//!                      join → discover → crack → exfil → report, with
//!                      battery-aware retry demonstrated mid-run
//! `wifikitty validate` load + validate the generated action catalog
//! `wifikitty help`     usage

use std::process::ExitCode;

use std::sync::{Arc, Mutex};
use wifikitty::capture_engine::{CaptureConfig, CaptureEngine};
use wifikitty::catalog::Catalog;
use wifikitty::crack_sync::{ClosureBackend, CrackSyncPipeline, ManualBackend};
use wifikitty::discovery::Discovery;
use wifikitty::dispatch::{RetryPolicy, ScopePolicy};
use wifikitty::engine::{EngineConfig, EngineIo, Orchestrator, DEFAULT_SCAN_INTERVAL_S};
use wifikitty::event_bus::{EngineEvent, EventBus};
use wifikitty::join::{JoinLedger, JoinSupervisor};
use wifikitty::loot::{CrackedRecord, LootStore, PowerState, ReportDoc, StolenRecord};
use wifikitty::manifest::ManifestState;
use wifikitty::rewards::{RewardLedger, XP_PER_CRACK};
use wifikitty::sim::{self, FakeRadioDriver};
use wifikitty::state_store::store_at;

fn cmd_validate() -> ExitCode {
    match Catalog::load_generated() {
        Ok(catalog) => {
            println!(
                "catalog schema_version={} actions={}",
                catalog.schema_version,
                catalog.actions.len()
            );
            for a in &catalog.actions {
                println!(
                    "  {} v{} risk={:?} arm={:?} parent={:?} ports={:?} timeout={}s",
                    a.id, a.version, a.risk_tier, a.arm_required, a.parent, a.ports, a.timeout_s
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("catalog invalid: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_sim() -> ExitCode {
    let catalog = match Catalog::load_generated() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("catalog invalid: {e}");
            return ExitCode::FAILURE;
        }
    };
    match sim::run_demo(&catalog) {
        Ok(out) => {
            for event in &out.events {
                // EngineEvent serialization is infallible for this data shape.
                let line = serde_json::to_string(event).expect("event serialization");
                println!("{line}");
            }
            eprintln!(
                "sim ok: manifest={} cracked={} xp={}",
                out.manifest.len(),
                out.manifest
                    .count_state(wifikitty::manifest::ManifestState::Cracked),
                out.total_xp
            );
        }
        Err(e) => {
            eprintln!("sim failed: {e}");
            return ExitCode::FAILURE;
        }
    }
    // Post-join parity hunt (docs/bjorn-parity.md): discover → identify →
    // vuln → brute-force → exfil, every gate exercised, zero hardware.
    match sim::run_parity_demo(&catalog) {
        Ok(out) => {
            for event in &out.events {
                let line = serde_json::to_string(event).expect("event serialization");
                println!("{line}");
            }
            eprintln!(
                "parity ok: cracked={} loot={} xp={}",
                out.cracked_services.len(),
                out.loot.len(),
                out.total_xp
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("parity hunt failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_engine() -> ExitCode {
    let catalog = match Catalog::load_generated() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("catalog invalid: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut orch = Orchestrator::new();
    // §8.8 layout under one data root: loot/ + state/ + logs/.
    let root = std::path::PathBuf::from("target/engine-demo");
    // Demo sandbox: the taxonomy artifacts (loot/ + potfile/) reset for a
    // deterministic run — the engine itself treats them as append-only
    // books (§8.8). The state/+logs/ durability demo (the cumulative
    // audit ring) persists across runs, as the self-check below proves.
    let _ = std::fs::remove_dir_all(root.join("loot"));
    let _ = std::fs::remove_dir_all(root.join("potfile"));
    let cfg = EngineConfig {
        loot_dir: Some(root.join("loot")),
        state_dir: Some(root.clone()),
        ..EngineConfig::default()
    };
    let scope = ScopePolicy {
        deny_hosts: vec!["10.0.0.9".into()],
        ..ScopePolicy::default()
    };
    let arms = sim::parity_arms();
    let retry = RetryPolicy::default();
    let hosts = sim::demo_hosts();
    // Real-I/O seam bundle (m3 wiring): the loop runs on injected
    // handles — the sim fakes stand in for the device's ARP/service/file
    // bindings; the contracts (watchdog budgets, fail-closed errors, cap
    // enforcement, taxonomy layout) are identical (§7 seam discipline).
    let connector: Arc<Mutex<dyn wifikitty::attack::ServiceConnector>> =
        Arc::new(Mutex::new(sim::DemoConnector));
    let exfil_source = sim::DemoExfilSource;
    let loot_store = LootStore::new(root.clone());
    let io = EngineIo {
        hosts: &hosts,
        connector: &connector,
        exfil_source: &exfil_source,
        store: &loot_store,
        power: PowerState::OnAc,
    };
    // The spine: typed events out; the reward/pet ledger rides along as a
    // pure observer (§8.1) and is self-checked against the engine's books.
    let mut bus = EventBus::new();
    let ledger = Arc::new(Mutex::new(RewardLedger::default()));
    {
        let sink = ledger.clone();
        bus.subscribe(move |event: &EngineEvent| {
            sink.lock()
                .expect("ledger")
                .consume(event, sim::DEMO_NOW_EPOCH_S);
        });
    }
    // Join-driver seam (§8.4/§8.6): the supervisor drives the STA link
    // through the injected network view; the JoinLedger folds its events
    // into the engine state the orchestrator gates on (parity row 1:
    // Bjorn's `is_wifi_connected()`).
    let mut joiner = JoinSupervisor::new();
    joiner.provision(sim::DEMO_JOIN_SSID);
    let mut view = sim::DemoJoinView::new();
    let join_ledger = Arc::new(Mutex::new(JoinLedger::default()));
    {
        let sink = join_ledger.clone();
        bus.subscribe(move |event: &EngineEvent| {
            sink.lock().expect("join ledger").consume(event);
        });
    }
    let t0 = sim::DEMO_NOW_EPOCH_S;
    // Epoch 0 runs while the link is still down: the join gate blocks it
    // (auditable, never silent), then the supervisor joins and the fold
    // unblocks the loop.
    if let Err(e) = orch.step(&catalog, &arms, &scope, &retry, &cfg, t0, &io, &mut bus) {
        eprintln!("engine failed: {e}");
        return ExitCode::FAILURE;
    }
    if let Err(e) = joiner.sync(&mut view, &mut bus) {
        eprintln!("engine failed: join supervisor: {e}");
        return ExitCode::FAILURE;
    }
    orch.join = join_ledger.lock().expect("join ledger").state().clone();
    if !orch.join.is_joined() {
        eprintln!("engine failed: join gate never opened (fold disagrees)");
        return ExitCode::FAILURE;
    }
    // Three joined epochs: full sweep, then two idle ticks (intervals
    // not due → cooldown / skip-cracked behavior; the first joined epoch
    // was t0+1, so the 180 s rescan comes due one second after the
    // third — the due-rescan cadence itself is pinned by the engine's
    // cargo tests).
    for now in [t0 + 1, t0 + 2, t0 + DEFAULT_SCAN_INTERVAL_S] {
        if let Err(e) = orch.step(&catalog, &arms, &scope, &retry, &cfg, now, &io, &mut bus) {
            eprintln!("engine failed: {e}");
            return ExitCode::FAILURE;
        }
    }
    for event in bus.events() {
        let line = serde_json::to_string(event).expect("event serialization");
        println!("{line}");
    }
    // Join-seam self-check: the gate blocked exactly once (the unjoined
    // epoch), and the join events arrived in honest order.
    let kinds: Vec<&str> = bus.events().iter().map(|e| e.kind()).collect();
    let blocked = kinds.iter().filter(|k| **k == "join_gate_blocked").count();
    let started = kinds.iter().position(|k| *k == "join_started");
    let succeeded = kinds.iter().position(|k| *k == "join_succeeded");
    let order_ok = match (started, succeeded) {
        (Some(a), Some(b)) => a < b,
        _ => false,
    };
    if blocked != 1 || !order_ok {
        eprintln!(
            "engine failed: join gate/join event sequence wrong (blocked={blocked}, started={started:?}, succeeded={succeeded:?})"
        );
        return ExitCode::FAILURE;
    }
    // Wiring self-check: the reward/pet consumer must agree with the
    // engine's own books, and the §8.8 state + audit must be on disk.
    let ledger = ledger.lock().expect("ledger");
    if ledger.xp != orch.xp || ledger.kill_feed.len() != orch.cracked.len() {
        eprintln!(
            "engine failed: reward ledger out of sync (xp {} vs {}, feed {} vs {})",
            ledger.xp,
            orch.xp,
            ledger.kill_feed.len(),
            orch.cracked.len()
        );
        return ExitCode::FAILURE;
    }
    let store = wifikitty::state_store::store_at(&root);
    match store.load_state() {
        Ok(Some(state)) if state.xp == orch.xp => {}
        Ok(other) => {
            eprintln!("engine failed: persisted state missing or stale: {other:?}");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("engine failed: state store: {e}");
            return ExitCode::FAILURE;
        }
    }
    // The audit ring is cumulative across restarts (§8.8 durability):
    // require the ring to END with this run's events, byte-identical.
    match store.audit_len() {
        Err(e) => {
            eprintln!("engine failed: audit ring: {e}");
            return ExitCode::FAILURE;
        }
        Ok(n) if n < bus.events().len() => {
            eprintln!(
                "engine failed: audit ring incomplete: {n} < {}",
                bus.events().len()
            );
            return ExitCode::FAILURE;
        }
        Ok(_) if bus.events().is_empty() => {}
        Ok(_) => {
            let raw = std::fs::read_to_string(store.audit_path()).expect("audit file");
            let lines: Vec<serde_json::Value> = raw
                .lines()
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_str(l).expect("valid audit JSONL"))
                .collect();
            let tail = &lines[lines.len() - bus.events().len()..];
            for (event, line) in bus.events().iter().zip(tail) {
                let expected = serde_json::to_value(event).expect("event serialization");
                if *line != expected {
                    eprintln!("engine failed: audit tail mismatch: {line} != {expected}");
                    return ExitCode::FAILURE;
                }
            }
        }
    }
    // §8.8 taxonomy self-check: the store's artifacts agree with the
    // engine's books exactly (potfile lines = cracks, stolen manifest =
    // loot records), and the run report (§9-M3 artifact) round-trips
    // typed from the books.
    let count_lines = |p: std::path::PathBuf| -> usize {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.is_empty())
            .count()
    };
    let pot_lines = count_lines(root.join("potfile/crackedpwd.jsonl"));
    let stolen_lines = count_lines(root.join("loot/data_stolen/stolen.jsonl"));
    if pot_lines != orch.cracked.len() || stolen_lines != orch.loot.len() {
        eprintln!(
            "engine failed: taxonomy out of sync (potfile {} vs cracks {}, stolen {} vs loot {})",
            pot_lines,
            orch.cracked.len(),
            stolen_lines,
            orch.loot.len()
        );
        return ExitCode::FAILURE;
    }
    let doc = ReportDoc {
        generated_epoch_s: t0 + DEFAULT_SCAN_INTERVAL_S,
        hosts_discovered: hosts.len(),
        cracked: orch.cracked.clone(),
        loot: orch.loot.clone(),
        findings: orch.findings.clone(),
        xp: orch.xp,
    };
    if let Err(e) = loot_store.write_report(&doc) {
        eprintln!("engine failed: report: {e}");
        return ExitCode::FAILURE;
    }
    let latest: ReportDoc = serde_json::from_str(
        &std::fs::read_to_string(root.join("loot/reports/latest.json")).expect("latest report"),
    )
    .expect("typed report");
    if latest != doc {
        eprintln!("engine failed: report does not round-trip");
        return ExitCode::FAILURE;
    }
    eprintln!(
        "engine ok: cracked={} loot={} findings={} xp={}",
        orch.cracked.len(),
        orch.loot.len(),
        orch.findings.len(),
        orch.xp
    );
    ExitCode::SUCCESS
}

/// §9-M3 host-side exit demo: the unattended autonomous hunt — one run,
/// zero interaction: join (supervisor + event-sourced fold) → discover
/// (ARP-first sweep + service identify through the discovery connector
/// seam, bridged into the loop's network view) → crack (gated,
/// watchdog-wrapped connector attempts) → exfil (cap-enforced, §8.8
/// taxonomy) → report, with battery-aware retry demonstrated mid-run:
/// a critical-battery epoch pauses the armed sweep audibly while
/// discovery/identify/vuln still run and no credential is spent, and
/// the AC epoch that follows cracks and exfils freely. Every
/// self-check below is exit evidence; any mismatch fails the run.
fn cmd_lab() -> ExitCode {
    let fail = |msg: String| -> ExitCode {
        eprintln!("lab failed: {msg}");
        ExitCode::FAILURE
    };
    let catalog = match Catalog::load_generated() {
        Ok(c) => c,
        Err(e) => return fail(format!("catalog invalid: {e}")),
    };
    // §8.8 layout under one data root: loot/ + potfile/ + state/ + logs/.
    let root = std::path::PathBuf::from("target/lab-demo");
    // Demo sandbox: the run is deterministic and idempotent (the engine
    // itself treats the root as durable state — the reset is the demo's,
    // not the engine's; durability is proven by the audit/state checks).
    let _ = std::fs::remove_dir_all(&root);
    let cfg = EngineConfig {
        loot_dir: Some(root.join("loot")),
        state_dir: Some(root.clone()),
        ..EngineConfig::default()
    };
    let scope = ScopePolicy {
        deny_hosts: vec!["10.0.0.9".into()],
        ..ScopePolicy::default()
    };
    let arms = sim::parity_arms();
    let retry = RetryPolicy::default();
    let t0 = sim::DEMO_NOW_EPOCH_S;

    // The spine: typed events out; the reward/pet ledger rides along as a
    // pure observer (§8.1) and is self-checked against the engine's books.
    let mut bus = EventBus::new();
    let ledger = Arc::new(Mutex::new(RewardLedger::default()));
    {
        let sink = ledger.clone();
        bus.subscribe(move |event: &EngineEvent| {
            sink.lock()
                .expect("ledger")
                .consume(event, sim::DEMO_NOW_EPOCH_S);
        });
    }
    // Join-driver seam (§8.4/§8.6): the supervisor drives the STA link
    // through the injected network view; the JoinLedger folds its events
    // into the gate state the orchestrator consults (parity row 1).
    let mut joiner = JoinSupervisor::new();
    joiner.provision(sim::DEMO_JOIN_SSID);
    let mut join_view = sim::DemoJoinView::new();
    let join_ledger = Arc::new(Mutex::new(JoinLedger::default()));
    {
        let sink = join_ledger.clone();
        bus.subscribe(move |event: &EngineEvent| {
            sink.lock().expect("join ledger").consume(event);
        });
    }

    // The real-I/O seam bundle (m3 wiring): the device binds real
    // ARP/scan/probe, service-connector and file-fetch implementations
    // behind these same traits; the sim fakes stand in on the host, and
    // the contracts (watchdog budgets, fail-closed errors, cap
    // enforcement, taxonomy layout) are identical (§7 seam discipline).
    let connector: Arc<Mutex<dyn wifikitty::attack::ServiceConnector>> =
        Arc::new(Mutex::new(sim::DemoConnector));
    let exfil_source = sim::DemoExfilSource;
    let loot_store = LootStore::new(root.clone());

    let mut orch = Orchestrator::new(); // default: not joined (fail closed)

    // Phase 0 — the link is down: the join gate blocks the epoch
    // (auditable, never silent); no network view exists yet.
    let no_hosts: Vec<sim::FakeHost> = Vec::new();
    let io0 = EngineIo {
        hosts: &no_hosts,
        connector: &connector,
        exfil_source: &exfil_source,
        store: &loot_store,
        power: PowerState::OnAc,
    };
    if let Err(e) = orch.step(&catalog, &arms, &scope, &retry, &cfg, t0, &io0, &mut bus) {
        return fail(format!("epoch {t0}: {e}"));
    }

    // Phase 1 — autonomous join: the supervisor drives the STA link and
    // the fold turns its events into the gate state.
    if let Err(e) = joiner.sync(&mut join_view, &mut bus) {
        return fail(format!("join supervisor: {e}"));
    }
    orch.join = join_ledger.lock().expect("join ledger").state().clone();
    if !orch.join.is_joined() {
        return fail("join gate never opened (fold disagrees)".into());
    }

    // Phase 2 — discovery connector: ARP-first sweep (CIDR-scoped,
    // new-host events) + per-host identify (verified ports, probed
    // services), bridged into the loop's network view via
    // `DiscoveredHost::to_engine_host` — the pipeline attacks from
    // connector output alone.
    let mut discovery = Discovery::new();
    let mut net = sim::DemoDiscoveryView::new();
    let discovered = match discovery.sweep(&mut net, &cfg.cidr, 64, &mut bus) {
        Ok(d) => d,
        Err(e) => return fail(format!("discovery sweep: {e}")),
    };
    let mut hosts: Vec<sim::FakeHost> = Vec::new();
    for d in &discovered {
        let id = match discovery.identify(&mut net, &d.ip, 64) {
            Ok(id) => id,
            Err(e) => return fail(format!("identify {}: {e}", d.ip)),
        };
        hosts.push(id.to_engine_host(0)); // vulns are vuln_scan's book
    }

    // Phase 3 — critical battery: the armed sweep pauses audibly while
    // discovery/identify/vuln still run; no credential is spent.
    let io_crit = EngineIo {
        hosts: &hosts,
        connector: &connector,
        exfil_source: &exfil_source,
        store: &loot_store,
        power: PowerState::Battery { pct: 4 },
    };
    if let Err(e) = orch.step(
        &catalog,
        &arms,
        &scope,
        &retry,
        &cfg,
        t0 + 1,
        &io_crit,
        &mut bus,
    ) {
        return fail(format!("epoch {}: {e}", t0 + 1));
    }
    if !orch.cracked.is_empty() || root.join("potfile/crackedpwd.jsonl").exists() {
        return fail("critical battery spent a credential".into());
    }

    // Phase 4 — AC power: the sweep runs. Gated, watchdog-wrapped
    // attempts crack; cap-enforced exfil fills the §8.8 taxonomy. The
    // final epoch is the *due* rescan (first joined epoch was t0+1, so
    // the 180 s cadence lands at t0+181): skip-cracked + retry-cooldown
    // behavior with no new credentials spent.
    let io_ac = EngineIo {
        hosts: &hosts,
        connector: &connector,
        exfil_source: &exfil_source,
        store: &loot_store,
        power: PowerState::OnAc,
    };
    for now in [t0 + 2, t0 + 1 + DEFAULT_SCAN_INTERVAL_S] {
        if let Err(e) = orch.step(&catalog, &arms, &scope, &retry, &cfg, now, &io_ac, &mut bus) {
            return fail(format!("epoch {now}: {e}"));
        }
    }

    // stdout JSONL surface: the run's event stream, in order.
    for event in bus.events() {
        let line = serde_json::to_string(event).expect("event serialization");
        println!("{line}");
    }

    // --- Self-checks: the §9-M3 exit evidence, all in one run. ---
    let kinds: Vec<&str> = bus.events().iter().map(|e| e.kind()).collect();
    let count = |k: &str| kinds.iter().filter(|x| **x == k).count();

    // Join: blocked exactly once (the unjoined epoch), honest order.
    let blocked = count("join_gate_blocked");
    let started = kinds.iter().position(|k| *k == "join_started");
    let succeeded = kinds.iter().position(|k| *k == "join_succeeded");
    if blocked != 1 || !matches!((started, succeeded), (Some(a), Some(b)) if a < b) {
        return fail(format!(
            "join gate/event sequence wrong (blocked={blocked}, started={started:?}, succeeded={succeeded:?})"
        ));
    }

    // Discovery: connector output drove the run — new hosts are events,
    // the view entered the loop twice (initial + due rescan), and the
    // out-of-scope subnet never touched the spine.
    if count("new_host_detected") != 4 || count("hosts_discovered") != 2 {
        return fail(format!(
            "discovery events wrong (new={} discovered={})",
            count("new_host_detected"),
            count("hosts_discovered")
        ));
    }
    if bus
        .events()
        .iter()
        .any(|e| e.to_jsonl().contains("192.168.1.5"))
    {
        return fail("out-of-scope host reached the event spine".into());
    }

    // Battery: the sweep paused exactly once, before any crack; the AC
    // epochs after it cracked and exfilled freely.
    let paused = kinds.iter().position(|k| *k == "attack_sweep_paused");
    let first_crack = kinds.iter().position(|k| *k == "service_cracked");
    if count("attack_sweep_paused") != 1
        || !matches!((paused, first_crack), (Some(p), Some(c)) if p < c)
    {
        return fail(format!(
            "battery pause wrong (paused={paused:?}, first_crack={first_crack:?})"
        ));
    }

    // Books: the demo network yields exactly its scripted credentials.
    if orch.cracked.len() != 3 || orch.xp != 450 || orch.loot.len() != 3 || orch.findings.len() != 3
    {
        return fail(format!(
            "books wrong (cracked={} loot={} findings={} xp={})",
            orch.cracked.len(),
            orch.loot.len(),
            orch.findings.len(),
            orch.xp
        ));
    }

    // Reward consumer agrees with the engine's books.
    let ledger = ledger.lock().expect("ledger");
    if ledger.xp != orch.xp || ledger.kill_feed.len() != orch.cracked.len() {
        return fail(format!(
            "reward ledger out of sync (xp {} vs {}, feed {} vs {})",
            ledger.xp,
            orch.xp,
            ledger.kill_feed.len(),
            orch.cracked.len()
        ));
    }
    drop(ledger);

    // §8.8 taxonomy on disk agrees with the books — credentials in the
    // potfile only (§8.6) — and every loot record has its blob.
    let pot: Vec<CrackedRecord> =
        match std::fs::read_to_string(root.join("potfile/crackedpwd.jsonl")) {
            Ok(raw) => raw
                .lines()
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_str(l).expect("typed potfile"))
                .collect(),
            Err(e) => return fail(format!("potfile: {e}")),
        };
    let stolen: Vec<StolenRecord> =
        match std::fs::read_to_string(root.join("loot/data_stolen/stolen.jsonl")) {
            Ok(raw) => raw
                .lines()
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_str(l).expect("typed manifest"))
                .collect(),
            Err(e) => return fail(format!("stolen manifest: {e}")),
        };
    if pot.len() != orch.cracked.len()
        || pot
            .iter()
            .any(|r| r.user.is_empty() || r.password.is_empty())
    {
        return fail(format!(
            "potfile out of sync ({} lines vs {} cracks)",
            pot.len(),
            orch.cracked.len()
        ));
    }
    if stolen.len() != orch.loot.len() || stolen.iter().any(|r| r.bytes != 64) {
        return fail(format!(
            "stolen manifest out of sync ({} lines vs {} loot)",
            stolen.len(),
            orch.loot.len()
        ));
    }
    let blobs = std::fs::read_dir(root.join("loot/data_stolen"))
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().is_some_and(|x| x == "bin"))
                .count()
        })
        .unwrap_or(0);
    if blobs != orch.loot.len() {
        return fail(format!("blobs missing ({blobs} vs {})", orch.loot.len()));
    }

    // Durable state + audit ring: the versioned state matches the books
    // and the ring holds this run's events, byte-identical.
    let store = store_at(&root);
    match store.load_state() {
        Ok(Some(state)) if state.xp == orch.xp => {}
        Ok(other) => return fail(format!("persisted state missing or stale: {other:?}")),
        Err(e) => return fail(format!("state store: {e}")),
    }
    match store.audit_len() {
        Err(e) => return fail(format!("audit ring: {e}")),
        Ok(n) if n != bus.events().len() => {
            return fail(format!(
                "audit ring length {n} != {} events",
                bus.events().len()
            ))
        }
        _ => {}
    }
    let raw = std::fs::read_to_string(store.audit_path()).expect("audit file");
    let lines: Vec<serde_json::Value> = raw
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).expect("valid audit JSONL"))
        .collect();
    for (event, line) in bus.events().iter().zip(&lines) {
        let expected = serde_json::to_value(event).expect("event serialization");
        if *line != expected {
            return fail(format!("audit mismatch: {line} != {expected}"));
        }
    }

    // The run report (§9-M3 artifact) round-trips typed from the books.
    let doc = ReportDoc {
        generated_epoch_s: t0 + 1 + DEFAULT_SCAN_INTERVAL_S,
        hosts_discovered: hosts.len(),
        cracked: orch.cracked.clone(),
        loot: orch.loot.clone(),
        findings: orch.findings.clone(),
        xp: orch.xp,
    };
    if let Err(e) = loot_store.write_report(&doc) {
        return fail(format!("report: {e}"));
    }
    let latest: ReportDoc = serde_json::from_str(
        &std::fs::read_to_string(root.join("loot/reports/latest.json")).expect("latest report"),
    )
    .expect("typed report");
    if latest != doc {
        return fail("report does not round-trip".into());
    }

    eprintln!(
        "lab ok: joined={} discovered={} cracked={} loot={} findings={} xp={} battery_pause=yes report=latest.json",
        sim::DEMO_JOIN_SSID,
        hosts.len(),
        orch.cracked.len(),
        orch.loot.len(),
        orch.findings.len(),
        orch.xp
    );
    ExitCode::SUCCESS
}

/// §9-M1 host-side exit demo: the headless capture engine runs a full
/// multi-epoch loop — scan → pre-scan gating → lever work → verified
/// acceptance → durable manifest → submit → crack-sync → reward — with
/// §8.8 durability, then "reboots" (resumes from disk) and continues
/// without double-counting. Zero surfaces attached throughout: the exit
/// criterion is that the engine passes with no display/UI consumers.
fn cmd_capture() -> ExitCode {
    let fail = |msg: String| -> ExitCode {
        eprintln!("capture failed: {msg}");
        ExitCode::FAILURE
    };
    let catalog = match Catalog::load_generated() {
        Ok(c) => c,
        Err(e) => return fail(format!("catalog invalid: {e}")),
    };
    // §8.8 layout under one data root: manifests/ + state/ + logs/.
    let root = std::path::PathBuf::from("target/capture-demo");
    // Demo sandbox: reset for a deterministic run. (The engine itself
    // treats this root as durable state — the reset is the demo's, not
    // the engine's; `CaptureEngine::load` resume semantics are proven
    // by the restart self-check below and the cargo tests.)
    let _ = std::fs::remove_dir_all(&root);
    let cfg = CaptureConfig {
        state_dir: Some(root.clone()),
        ..Default::default()
    };
    let store = store_at(&root);
    let aps = sim::demo_aps();
    let arms = sim::demo_arms();
    let scope = ScopePolicy::default();
    let retry = RetryPolicy::default();
    let mut oracle =
        ClosureBackend(|bssid: &str| aps.iter().any(|a| a.bssid == bssid && a.crackable));
    let t0 = sim::DEMO_NOW_EPOCH_S;

    // Boot 1: two epochs, persisting after each.
    let mut driver = FakeRadioDriver::new(aps.clone());
    let mut engine = CaptureEngine::new();
    let mut bus = EventBus::new();
    let mut reports = Vec::new();
    for now in [t0, t0 + 300] {
        match engine.epoch(
            &catalog,
            &arms,
            &scope,
            &retry,
            &cfg,
            now,
            &mut driver,
            &mut oracle,
            &mut bus,
        ) {
            Ok(r) => reports.push(r),
            Err(e) => return fail(format!("epoch: {e}")),
        }
    }
    let boot1_events = bus.events().len();
    let boot1_xp = engine.xp;
    drop(engine);

    // "Reboot": fresh engine + bus, resumed from the durable root.
    let mut driver2 = FakeRadioDriver::new(aps.clone());
    let mut engine2 = match CaptureEngine::load(&root) {
        Ok(e) => e,
        Err(e) => return fail(format!("resume: {e}")),
    };
    let mut bus2 = EventBus::new();
    let r3 = match engine2.epoch(
        &catalog,
        &arms,
        &scope,
        &retry,
        &cfg,
        t0 + 2_000,
        &mut driver2,
        &mut oracle,
        &mut bus2,
    ) {
        Ok(r) => r,
        Err(e) => return fail(format!("post-restart epoch: {e}")),
    };

    // stdout JSONL surface: both boots' event streams, in order.
    for event in bus.events().iter().chain(bus2.events().iter()) {
        let line = serde_json::to_string(event).expect("event serialization");
        println!("{line}");
    }

    // --- Self-checks: the host-side §9-M1 exit evidence ---
    // 1. Headless: zero surfaces attached, both boots.
    if bus.subscriber_count() != 0 || bus2.subscriber_count() != 0 {
        return fail("surfaces attached: demo must run headless".into());
    }
    // 2. The books: epoch 1 captures 3 + cracks 2 (no false-positive XP
    //    for the uncrackable lab AP); post-capture epochs re-lever
    //    nothing — including after the reboot (skip-captured reads the
    //    reloaded manifest).
    let (r1, r2) = (&reports[0], &reports[1]);
    if (r1.verified, r1.cracked, r1.xp_delta, r1.skipped_captured) != (3, 2, 2 * XP_PER_CRACK, 0) {
        return fail(format!("epoch-1 books wrong: {r1:?}"));
    }
    if (r2.verified, r2.cracked, r2.xp_delta, r2.skipped_captured) != (0, 0, 0, 3) {
        return fail(format!("epoch-2 books wrong: {r2:?}"));
    }
    if (r3.verified, r3.cracked, r3.skipped_captured) != (0, 0, 3) || engine2.xp != boot1_xp {
        return fail(format!(
            "post-restart books wrong: {r3:?} xp={}",
            engine2.xp
        ));
    }
    // 3. The disk: manifest + versioned state + blacklist all reload and
    //    agree; the audit ring is cumulative and ends with boot-2 events.
    let manifest = match store.load_manifests() {
        Ok(Some(m)) => m,
        other => return fail(format!("manifest reload: {other:?}")),
    };
    if manifest.len() != 3 || manifest.count_state(ManifestState::Cracked) != 2 {
        return fail("manifest on disk wrong".into());
    }
    if manifest
        .get("02:aa:bb:00:00:03")
        .map(|e| e.state != ManifestState::Submitted)
        .unwrap_or(true)
    {
        return fail("lab AP must stay submitted-uncracked (no false XP)".into());
    }
    match store.load_state() {
        Ok(Some(s)) if s.xp == boot1_xp && s.cracked_count == 2 => {}
        other => return fail(format!("state reload: {other:?}")),
    }
    if !store.blacklist_path().exists() {
        return fail("blacklist not persisted".into());
    }
    let boot2_len = bus2.events().len();
    match store.audit_len() {
        Err(e) => return fail(format!("audit ring: {e}")),
        Ok(n) if n < boot1_events + boot2_len => {
            return fail(format!("audit ring incomplete: {n}"));
        }
        Ok(_) if boot2_len == 0 => {}
        Ok(_) => {
            let raw = std::fs::read_to_string(store.audit_path()).expect("audit file");
            let lines: Vec<serde_json::Value> = raw
                .lines()
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_str(l).expect("valid audit JSONL"))
                .collect();
            let tail = &lines[lines.len() - boot2_len..];
            for (event, line) in bus2.events().iter().zip(tail) {
                let expected = serde_json::to_value(event).expect("event serialization");
                if *line != expected {
                    return fail(format!("audit tail mismatch: {line} != {expected}"));
                }
            }
        }
    }
    eprintln!(
        "capture loop ok: epochs=3 verified={} cracked={} xp={} restarted=yes headless=yes",
        r1.verified, r1.cracked, boot1_xp
    );
    ExitCode::SUCCESS
}

/// §9-M2 exit demo: the reward loop end-to-end on the host — capture →
/// submit → crack (local fake backend) → reward events → pet ledger +
/// learning corrections, with a measurable strategy shift across epochs.
/// The ledger rides the event spine as a pure observer (§8.1) and is
/// self-checked against the engine's books at every epoch boundary.
fn cmd_reward() -> ExitCode {
    let fail = |msg: String| -> ExitCode {
        eprintln!("reward loop failed: {msg}");
        ExitCode::FAILURE
    };
    let catalog = match Catalog::load_generated() {
        Ok(c) => c,
        Err(e) => return fail(format!("catalog invalid: {e}")),
    };
    let mesh = "02:aa:bb:00:00:01";
    let cafe = "02:aa:bb:00:00:02";
    let cfg = CaptureConfig::default();
    let mut engine = CaptureEngine::new();
    let mut bus = EventBus::new();
    let ledger = Arc::new(Mutex::new(RewardLedger::default()));
    // The injected clock rides along so ledger timestamps are honest
    // (§8.7: kill-feed entries carry their epoch).
    let t0 = sim::DEMO_NOW_EPOCH_S;
    let clock = Arc::new(Mutex::new(t0));
    {
        let sink = ledger.clone();
        let clk = clock.clone();
        bus.subscribe(move |event: &EngineEvent| {
            let now = *clk.lock().expect("clock");
            sink.lock().expect("ledger").consume(event, now);
        });
    }
    // Local fake crack source: a manual import that knows mesh-home.
    let pipeline = |psk: &str| {
        CrackSyncPipeline::new(vec![Box::new(
            ManualBackend::from_text(&format!(r#"{{"bssid":"{mesh}","psk":"{psk}"}}"#))
                .expect("manual import"),
        )])
    };
    let interval = wifikitty::targeting::DEFAULT_REVERIFY_INTERVAL_S;

    // Epoch 1: capture → submit → crack mesh; the cafe material goes
    // conclusive-negative (unknown to the backend, fail closed).
    let mut driver = FakeRadioDriver::new(sim::demo_aps());
    let mut p1 = pipeline("pw-demo");
    *clock.lock().expect("clock") = t0;
    let r1 = match engine.epoch(
        &catalog,
        &sim::demo_arms(),
        &ScopePolicy::default(),
        &RetryPolicy::default(),
        &cfg,
        t0,
        &mut driver,
        &mut p1,
        &mut bus,
    ) {
        Ok(r) => r,
        Err(e) => return fail(format!("epoch 1: {e}")),
    };
    if (r1.verified, r1.submitted, r1.cracked) != (3, 3, 1) {
        return fail(format!("epoch 1 wrong: {r1:?}"));
    }
    // Epoch 2 (reverify due): the re-crack confirms — same PSK, no
    // rotation; XP accrues again (bounded by the reverify interval).
    let mut p2 = pipeline("pw-demo");
    *clock.lock().expect("clock") = t0 + interval;
    let r2 = match engine.epoch(
        &catalog,
        &sim::demo_arms(),
        &ScopePolicy::default(),
        &RetryPolicy::default(),
        &cfg,
        t0 + interval,
        &mut driver,
        &mut p2,
        &mut bus,
    ) {
        Ok(r) => r,
        Err(e) => return fail(format!("epoch 2: {e}")),
    };
    if (r2.reverify_started, r2.cracked) != (1, 1) {
        return fail(format!("epoch 2 wrong: {r2:?}"));
    }

    // Self-checks: the pet ledger must agree with the engine's books,
    // and the learning corrections must have shifted the strategy rank.
    let ledger = ledger.lock().expect("ledger");
    if ledger.xp != engine.xp || engine.xp != 2 * XP_PER_CRACK {
        return fail(format!(
            "pet XP out of sync (ledger {} vs engine {})",
            ledger.xp, engine.xp
        ));
    }
    if ledger.composite_delta != engine.xp || ledger.cracks != engine.cracked_count as u32 {
        return fail("composite/crack stream out of sync".into());
    }
    if ledger.kill_feed.len() != engine.cracked_count {
        return fail("kill-feed out of sync".into());
    }
    // The pet's themed book (loki pattern, §8.7) — printed for the exit
    // demo; timestamps included.
    for entry in &ledger.kill_feed {
        println!(
            "kill-feed: [{}s] +{} {}",
            entry.epoch_s - t0,
            entry.amount,
            entry.reason
        );
    }
    let producer = match engine.bandit.producer(mesh) {
        Some(p) => p.to_string(),
        None => return fail("no producing-strategy provenance".into()),
    };
    let conf = match engine.genes.get(&producer) {
        Some(g) => g.confidence,
        None => return fail("no crystallized gene".into()),
    };
    // Measurable strategy shift: the crack-validated target ranks first,
    // the never-cracked cafe material decayed, and the gene's
    // crack-validated confidence rose across epochs.
    if engine.bandit.rank().first().map(|r| r.0.as_str()) != Some(mesh) {
        return fail("strategy ranking did not shift".into());
    }
    if engine.bandit.target(cafe).map(|c| c.successes) != Some(0) {
        return fail("never-cracked material did not decay".into());
    }
    let expected_conf =
        wifikitty::genes::GENE_BIRTH_CONFIDENCE + wifikitty::genes::CRYSTALLIZE_STEP;
    if (conf - expected_conf).abs() > 1e-9 {
        return fail(format!("gene confidence wrong: {conf}"));
    }
    eprintln!(
        "reward loop ok: cracks={} pet_xp={} composite={} gene_conf={:.1} rank1={} headless=yes",
        engine.cracked_count, ledger.xp, ledger.composite_delta, conf, mesh
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("sim") => cmd_sim(),
        Some("capture") => cmd_capture(),
        Some("reward") => cmd_reward(),
        Some("engine") => cmd_engine(),
        Some("lab") => cmd_lab(),
        Some("validate") => cmd_validate(),
        Some("help") | Some("-h") | Some("--help") => {
            println!("usage: wifikitty [sim|capture|reward|engine|lab|validate|help]");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command `{other}` (try: wifikitty help)");
            ExitCode::FAILURE
        }
    }
}
