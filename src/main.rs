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
//! `wifikitty pet`      §9-M4 exit: the 48h unattended pet duty cycle —
//!                      mood reacts to cracks/battery/idle, comments
//!                      never silent (offline template floor), e-ink
//!                      face renders with pause-reasons, pet state
//!                      survives a mid-hysteresis simulated reboot
//! `wifikitty provision` §9-M5 exit: the §8.6 provisioning portal —
//!                      first-boot portal, owner-only book, saved-book
//!                      STA join, identity-only webhook + status doc
//! `wifikitty validate` load + validate the generated action catalog
//! `wifikitty help`     usage

use std::process::ExitCode;

use std::sync::{Arc, Mutex};
use wifikitty::capture_engine::{CaptureConfig, CaptureEngine};
use wifikitty::catalog::Catalog;
use wifikitty::comment::{CommentContext, CommentTier, Narrator};
use wifikitty::crack_sync::{ClosureBackend, CrackSyncPipeline, ManualBackend};
use wifikitty::discovery::Discovery;
use wifikitty::dispatch::{Arms, RetryPolicy, ScopePolicy};
use wifikitty::eink::{self, EinkDriver};
use wifikitty::engine::{EngineConfig, EngineIo, Orchestrator, DEFAULT_SCAN_INTERVAL_S};
use wifikitty::event_bus::{EngineEvent, EventBus};
use wifikitty::join::{JoinLedger, JoinSupervisor};
use wifikitty::loot::{
    BatteryPolicy, CrackedRecord, LootStore, PowerState, ReportDoc, StolenRecord,
};
use wifikitty::manifest::ManifestState;
use wifikitty::pet::{Mood, PetPersona, PetPolicy};
use wifikitty::provision::{
    provision_join, render_portal_page, PortalSubmission, Preset, ProvisionConfig, WebhookPayload,
};
use wifikitty::rewards::{RewardLedger, RewardWeights, XP_PER_CRACK};
use wifikitty::sim::{self, FakeRadioDriver};
use wifikitty::state_store::store_at;
use wifikitty::status::{render_status_page, StatusDoc};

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

/// §9-M4 host-side exit demo: the 48h unattended pet duty cycle.
///
/// The pet runs unattended on the injected clock for 48 simulated
/// hours: the engine loop hunts (cracks land early, then skip-cracked
/// idles), a scripted power profile exercises duty cycling (AC →
/// critical-battery rest → low battery → AC), and the §8.7 personality
/// layer reacts: the mood ladder commits through every rung
/// (Content→Excited on the cracks, →Content as excitement decays,
/// →Bored on long idle, →Sleeping on critical battery, →Bored on
/// recovery), comments are narrated through the ladder's offline
/// template floor — **never silent offline** (no model backends are
/// attached at all) — and the e-ink face renders through the driver
/// seam with pause-reasons visible. Mid-run, at the first critical
/// commit, the pet layer "reboots" from §8.8 durable state: the
/// hysteresis window survives and the commit still happens exactly
/// once. Every check below is exit evidence; any mismatch fails.
fn cmd_pet() -> ExitCode {
    let fail = |msg: String| -> ExitCode {
        eprintln!("pet failed: {msg}");
        ExitCode::FAILURE
    };
    let catalog = match Catalog::load_generated() {
        Ok(c) => c,
        Err(e) => return fail(format!("catalog invalid: {e}")),
    };
    // §8.8 layout under one data root: loot/ + potfile/ + state/ + logs/.
    let root = std::path::PathBuf::from("target/pet-demo");
    // Demo sandbox: the run is deterministic and idempotent (the engine
    // treats the root as durable state — the reset is the demo's, not
    // the engine's; durability is proven by the reboot self-check).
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
    let battery = BatteryPolicy::default();
    let t0 = sim::DEMO_NOW_EPOCH_S;
    let td = t0 + 1; // duty start: the first joined epoch
    const DUTY_EPOCHS: u64 = 960; // 48 h at the 180 s engine cadence
    const HOUR_S: u64 = 3_600;

    /// The scripted power profile (duty cycling): AC for 20 h, then a
    /// critical-battery rest hour (4%), a low-battery hour (30% —
    /// attacks allowed, capped), then AC to the end.
    fn power_for(hours: u64) -> PowerState {
        match hours {
            20 => PowerState::Battery { pct: 4 },
            21 => PowerState::Battery { pct: 30 },
            _ => PowerState::OnAc,
        }
    }

    // The spine: typed events out. The reward ledger rides along as a
    // pure observer with an honest per-epoch clock (kill-feed
    // timestamps are the loop's, not a constant).
    let clock = Arc::new(Mutex::new(t0));
    let mut bus = EventBus::new();
    let ledger = Arc::new(Mutex::new(RewardLedger::default()));
    {
        let sink = ledger.clone();
        let clock = clock.clone();
        bus.subscribe(move |event: &EngineEvent| {
            let now = *clock.lock().expect("clock");
            sink.lock().expect("ledger").consume(event, now);
        });
    }

    // Join-driver seam (§8.4/§8.6): blocked epoch first (auditable),
    // then the supervisor joins and the fold opens the gate.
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

    let connector: Arc<Mutex<dyn wifikitty::attack::ServiceConnector>> =
        Arc::new(Mutex::new(sim::DemoConnector));
    let exfil_source = sim::DemoExfilSource;
    let loot_store = LootStore::new(root.clone());
    let store = store_at(&root);
    let hosts = sim::demo_hosts();
    let mut orch = Orchestrator::new(); // default: not joined (fail closed)

    // Phase 0 — the link is down: the join gate blocks the epoch.
    let no_hosts: Vec<sim::FakeHost> = Vec::new();
    let io0 = EngineIo {
        hosts: &no_hosts,
        connector: &connector,
        exfil_source: &exfil_source,
        store: &loot_store,
        power: PowerState::OnAc,
    };
    *clock.lock().expect("clock") = t0;
    if let Err(e) = orch.step(&catalog, &arms, &scope, &retry, &cfg, t0, &io0, &mut bus) {
        return fail(format!("epoch {t0}: {e}"));
    }

    // Phase 1 — autonomous join.
    if let Err(e) = joiner.sync(&mut join_view, &mut bus) {
        return fail(format!("join supervisor: {e}"));
    }
    orch.join = join_ledger.lock().expect("join ledger").state().clone();
    if !orch.join.is_joined() {
        return fail("join gate never opened (fold disagrees)".into());
    }

    // --- The §8.7 personality layer: pet + comment ladder + e-ink. ---
    let mut pet = PetPersona::default();
    // Offline discipline: NO model backends are attached — the template
    // floor answers every narration (never silent offline, §9-M4).
    let mut narrator = Narrator::default();
    let mut surface = sim::FakeEinkSurface::new();
    // (epoch, text, tier) for every comment; (mood, status) per rendered
    // face — the self-checks below read these.
    let mut comments: Vec<(u64, String, CommentTier)> = Vec::new();
    let mut face_log: Vec<(Mood, Option<String>)> = Vec::new();
    let mut mood_path: Vec<(Mood, Mood)> = Vec::new();
    let mut paused_epochs = 0usize;
    let mut pot_before_window: Option<usize> = None;
    let mut pot_after_window: Option<usize> = None;
    let mut rebooted = false;

    // Narrate one context through the ladder and publish it (the pet is
    // audibly alive: every comment rides the spine).
    #[allow(clippy::too_many_arguments)]
    fn narrate(
        narrator: &mut Narrator,
        arms: &Arms,
        bus: &mut EventBus,
        comments: &mut Vec<(u64, String, CommentTier)>,
        mood: Mood,
        kind: &'static str,
        subject: &str,
        now: u64,
    ) {
        let ctx = CommentContext {
            mood,
            event_kind: kind,
            subject,
            now_epoch_s: now,
        };
        let r = narrator.narrate(&ctx, arms, None, None);
        comments.push((now, r.text.clone(), r.tier));
        bus.publish(EngineEvent::CommentPosted {
            tier: r.tier,
            text: r.text,
        });
    }

    // Render the face through the driver seam (fake panel records it;
    // the device binds the real HAT behind the same trait).
    fn render_face(
        pet: &PetPersona,
        xp: i32,
        status: Option<&str>,
        surface: &mut sim::FakeEinkSurface,
        face_log: &mut Vec<(Mood, Option<String>)>,
    ) -> Result<(), wifikitty::eink::EinkError> {
        let ctx = eink::FaceContext::from_pet(&pet.state, xp as i64, status);
        let face = eink::render(&ctx);
        face_log.push((pet.state.mood, status.map(str::to_string)));
        surface.render(&face)
    }

    // --- The 48 h duty loop. ---
    let mut cursor = bus.events().len();
    for k in 0..DUTY_EPOCHS {
        let now = td + k * DEFAULT_SCAN_INTERVAL_S;
        let power = power_for((now - td) / HOUR_S);
        let duty_status = match power {
            PowerState::Battery { pct } if !battery.attacks_allowed(&power) => {
                Some(format!("duty: critical battery {pct}% — sweep paused"))
            }
            PowerState::Battery { pct } if pct <= battery.low_pct => {
                Some(format!("duty: low battery {pct}% — excitement capped"))
            }
            _ => None,
        };

        // §8.8 durability, mid-hysteresis: at the first critical commit
        // epoch the pet layer restarts from disk. The pending window is
        // saved and reloaded intact; the commit must still happen exactly
        // once, after the reboot. (The engine's books live on — this is
        // the pet-layer restart contract, §8.8 `state/pet_state.json`.)
        if k == 401 && !rebooted {
            if let Err(e) = store.save_pet_state(&pet.state) {
                return fail(format!("reboot save: {e}"));
            }
            let snapshot = pet.state.clone();
            let loaded = match store.load_pet_state() {
                Ok(Some(s)) => s,
                Ok(None) => return fail("reboot: pet state missing".into()),
                Err(e) => return fail(format!("reboot load: {e}")),
            };
            if loaded != snapshot {
                return fail("reboot: pet state did not round-trip".into());
            }
            if loaded.pending_mood != Some(Mood::Sleeping) {
                return fail(format!(
                    "reboot: hysteresis window not pending at save ({:?})",
                    loaded.pending_mood
                ));
            }
            pet = PetPersona {
                policy: PetPolicy::default(),
                weights: RewardWeights::default(),
                battery: BatteryPolicy::default(),
                state: loaded,
            };
            narrator = Narrator::default(); // stateless offline floor
            rebooted = true;
        }

        // Potfile bookends around the critical window (no credential is
        // spent while the sweep is paused).
        if k == 400 {
            pot_before_window = Some(
                std::fs::read_to_string(root.join("potfile/crackedpwd.jsonl"))
                    .map(|raw| raw.lines().filter(|l| !l.is_empty()).count())
                    .unwrap_or(0),
            );
        }
        if k == 420 {
            pot_after_window = Some(
                std::fs::read_to_string(root.join("potfile/crackedpwd.jsonl"))
                    .map(|raw| raw.lines().filter(|l| !l.is_empty()).count())
                    .unwrap_or(0),
            );
        }

        *clock.lock().expect("clock") = now;
        let io = EngineIo {
            hosts: &hosts,
            connector: &connector,
            exfil_source: &exfil_source,
            store: &loot_store,
            power,
        };
        if let Err(e) = orch.step(&catalog, &arms, &scope, &retry, &cfg, now, &io, &mut bus) {
            return fail(format!("epoch {now}: {e}"));
        }

        // Observe the epoch's events (producers publish, consumers
        // observe — on the loop's clock).
        let mut pause_reason: Option<String> = None;
        let new_len = bus.events().len();
        for i in cursor..new_len {
            let e = bus.events()[i].clone();
            pet.observe(&e, now);
            match &e {
                EngineEvent::AttackSweepPaused { reason } => {
                    paused_epochs += 1;
                    pause_reason = Some(reason.clone());
                }
                EngineEvent::ServiceCracked { host, service } => {
                    narrate(
                        &mut narrator,
                        &arms,
                        &mut bus,
                        &mut comments,
                        pet.state.mood,
                        "service_cracked",
                        &format!("{host}:{service}"),
                        now,
                    );
                }
                _ => {}
            }
        }
        cursor = new_len;

        // The pet ticks on the injected clock: a committed mood
        // transition is published (auditable, never silent) + narrated
        // + rendered.
        if let Some(t) = pet.tick(now, &power) {
            mood_path.push((t.from, t.to));
            bus.publish(EngineEvent::MoodChanged {
                from: t.from,
                to: t.to,
                reason: t.reason.clone(),
            });
            narrate(
                &mut narrator,
                &arms,
                &mut bus,
                &mut comments,
                t.to,
                "mood_changed",
                &format!("{:?}->{:?}", t.from, t.to),
                now,
            );
            let status = pause_reason
                .as_deref()
                .map(|r| format!("duty: {r}"))
                .or_else(|| duty_status.clone());
            if let Err(e) = render_face(
                &pet,
                orch.xp,
                status.as_deref(),
                &mut surface,
                &mut face_log,
            ) {
                return fail(format!("face render at {now}: {e:?}"));
            }
        }

        // Hourly patrol: narrate + render (the never-silent cadence and
        // the face-refresh cadence of the duty cycle).
        if (now - td).is_multiple_of(HOUR_S) {
            let hours = (now - td) / HOUR_S;
            narrate(
                &mut narrator,
                &arms,
                &mut bus,
                &mut comments,
                pet.state.mood,
                "duty_patrol", // no event table: the mood floor answers
                &format!("hour {hours} of 48 — {} hosts known", hosts.len()),
                now,
            );
            if let Err(e) = render_face(
                &pet,
                orch.xp,
                duty_status.as_deref(),
                &mut surface,
                &mut face_log,
            ) {
                return fail(format!("face render at {now}: {e:?}"));
            }
            // §8.8 checkpoint: the duty loop persists the pet's state on
            // the hourly cadence — a crash loses at most one hour of
            // mood history, never the book.
            if let Err(e) = store.save_pet_state(&pet.state) {
                return fail(format!("pet state checkpoint at {now}: {e}"));
            }
        }
    }

    // stdout JSONL surface: the run's event stream, in order.
    for event in bus.events() {
        let line = serde_json::to_string(event).expect("event serialization");
        println!("{line}");
    }

    // --- Self-checks: the §9-M4 exit evidence, all in one run. ---
    let kinds: Vec<&str> = bus.events().iter().map(|e| e.kind()).collect();
    let count = |k: &str| kinds.iter().filter(|x| **x == k).count();

    // Join: blocked exactly once, honest order.
    let blocked = count("join_gate_blocked");
    let started = kinds.iter().position(|k| *k == "join_started");
    let succeeded = kinds.iter().position(|k| *k == "join_succeeded");
    if blocked != 1 || !matches!((started, succeeded), (Some(a), Some(b)) if a < b) {
        return fail(format!(
            "join sequence wrong (blocked={blocked}, started={started:?}, succeeded={succeeded:?})"
        ));
    }

    // Duty cycle really ran for 48 h: discovery + vuln assessment kept
    // cadence across every epoch band.
    if count("hosts_discovered") < 900 || count("vuln_findings") < 500 {
        return fail(format!(
            "duty cadence wrong (discovered={} vulns={})",
            count("hosts_discovered"),
            count("vuln_findings")
        ));
    }

    // Books: the demo network yields exactly its scripted credentials,
    // once each (skip-cracked across 960 epochs).
    if orch.cracked.len() != 3 || orch.xp != 450 || orch.loot.len() != 3 {
        return fail(format!(
            "books wrong (cracked={} loot={} xp={})",
            orch.cracked.len(),
            orch.loot.len(),
            orch.xp
        ));
    }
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

    // Mood reacts (the §9-M4 exit, exact): the committed path runs
    // every rung — cracks thrill, excitement decays to baseline, idle
    // bores, critical battery rests, recovery wakes — and each commits
    // exactly once (the reboot never duplicates or loses one).
    let expected_path = vec![
        (Mood::Content, Mood::Excited),
        (Mood::Excited, Mood::Content),
        (Mood::Content, Mood::Bored),
        (Mood::Bored, Mood::Sleeping),
        (Mood::Sleeping, Mood::Bored),
    ];
    if mood_path != expected_path || count("mood_changed") != expected_path.len() {
        return fail(format!(
            "mood path wrong: {mood_path:?} (mood_changed events={})",
            count("mood_changed")
        ));
    }

    // Battery: the sweep paused every critical epoch (audible, never
    // silent) and no credential was spent while paused.
    if paused_epochs != 20 {
        return fail(format!(
            "critical-battery pauses wrong: {paused_epochs} != 20"
        ));
    }
    if count("attack_sweep_paused") != 20 {
        return fail(format!(
            "pause events wrong: {}",
            count("attack_sweep_paused")
        ));
    }
    match (pot_before_window, pot_after_window) {
        (Some(b), Some(a)) if b == a && b == 3 => {}
        other => return fail(format!("potfile not stable across the pause: {other:?}")),
    }

    // Never silent offline (the §9-M4 exit): 48 hourly patrols + 5 mood
    // transitions + 3 cracks = 56 comments, every one answered by the
    // offline template floor (no model backends attached), none empty,
    // and no silence gap longer than the hourly cadence (+ epoch slack).
    let expected_comments = 48 + expected_path.len() + 3;
    if comments.len() != expected_comments || count("comment_posted") != expected_comments {
        return fail(format!(
            "comment count wrong: {} narrated, {} posted (expected {expected_comments})",
            comments.len(),
            count("comment_posted")
        ));
    }
    if comments
        .iter()
        .any(|(_, text, _)| text.trim().is_empty() || text.contains("{subject}"))
    {
        return fail("empty or unresolved comment".into());
    }
    if comments
        .iter()
        .any(|(_, _, tier)| *tier != CommentTier::Templates)
    {
        return fail("a model tier answered offline — ladder gate wrong".into());
    }
    let mut comment_epochs: Vec<u64> = comments.iter().map(|(t, _, _)| *t).collect();
    comment_epochs.sort_unstable();
    if comment_epochs.first() != Some(&td) || comment_epochs.last() != Some(&(td + 47 * HOUR_S)) {
        return fail(format!(
            "comment span wrong: first={:?} last={:?} (expected {td}..{})",
            comment_epochs.first(),
            comment_epochs.last(),
            td + 47 * HOUR_S
        ));
    }
    let max_gap = comment_epochs
        .windows(2)
        .map(|w| w[1] - w[0])
        .max()
        .unwrap_or(0);
    if max_gap > HOUR_S + DEFAULT_SCAN_INTERVAL_S {
        return fail(format!("silence gap {max_gap}s exceeds the hourly cadence"));
    }

    // The face renders through the driver seam (the §9-M4 exit, host
    // side): every frame matches the mood at render time, and the
    // pause-reason line surfaces duty cycling during the critical hour.
    if surface.frames.len() != face_log.len() || face_log.len() != 48 + expected_path.len() {
        return fail(format!(
            "frame count wrong: {} rendered, {} logged (expected {})",
            surface.frames.len(),
            face_log.len(),
            48 + expected_path.len()
        ));
    }
    for (frame, (mood, status)) in surface.frames.iter().zip(&face_log) {
        if frame.expression != eink::Expression::from(*mood) {
            return fail(format!(
                "face expression {:?} != mood {mood:?}",
                frame.expression
            ));
        }
        if let Some(s) = status {
            if !frame.lines.iter().any(|l| l == s) {
                return fail(format!("pause-reason line missing from face: {s}"));
            }
        }
    }
    if !face_log
        .iter()
        .any(|(_, s)| s.as_deref().is_some_and(|s| s.contains("sweep paused")))
    {
        return fail("no face showed the critical-battery pause reason".into());
    }

    // Reboot durability: the pet layer restarted mid-hysteresis and the
    // durable state matches the live book (engine state + pet state).
    if !rebooted {
        return fail("reboot never happened".into());
    }
    match store.load_state() {
        Ok(Some(state)) if state.xp == orch.xp => {}
        Ok(other) => return fail(format!("persisted state missing or stale: {other:?}")),
        Err(e) => return fail(format!("state store: {e}")),
    }
    match store.load_pet_state() {
        Ok(Some(state)) if state == pet.state => {}
        Ok(other) => return fail(format!("persisted pet state missing or stale: {other:?}")),
        Err(e) => return fail(format!("pet state store: {e}")),
    }

    eprintln!(
        "pet ok: hours=48 cracked={} xp={} moods={} comments={} frames={} pauses={} never_silent=yes reboot=mid-hysteresis",
        orch.cracked.len(),
        orch.xp,
        std::iter::once(Mood::Content)
            .chain(mood_path.iter().map(|(_, to)| *to))
            .map(|m| format!("{m:?}").to_lowercase())
            .collect::<Vec<_>>()
            .join(">"),
        comments.len(),
        surface.frames.len(),
        paused_epochs
    );
    ExitCode::SUCCESS
}

/// §9-M1 host-side exit demo: the headless capture engine runs a full
/// multi-epoch loop — scan → pre-scan gating → lever work → verified
/// acceptance → durable manifest → submit → crack-sync → reward — with
/// §8.8 durability, then "reboots" (resumes from disk) and continues
/// without double-counting. Zero surfaces attached throughout: the exit
/// criterion is that the engine passes with no display/UI consumers.
/// §9-M5 host-side exit demo: the §8.6 provisioning portal + the web/
/// maintenance UI contract.
///
/// The buttonless device's provisioning flow, end to end on the host:
/// phase 0 proves the first-boot contract (an empty book raises the
/// captive portal — audible, nothing joins); phase 1 folds an operator
/// portal submission (wifi networks, home-lab preset, arm toggles)
/// into the book, fail-closed, and persists it owner-only (0600/0700,
/// §11 item 7) with a byte-for-byte round-trip; phase 2 proves the
/// saved book suppresses the portal and joins the strongest saved
/// network over STA; phase 3 exercises the operator surfaces — the
/// identity-only webhook projection (exactly three keys, so it
/// structurally cannot carry a credential) and the maintenance status
/// doc/page, which never echo the book's secrets. Every check below is
/// exit evidence; any mismatch fails.
fn cmd_provision() -> ExitCode {
    let fail = |msg: String| -> ExitCode {
        eprintln!("provision failed: {msg}");
        ExitCode::FAILURE
    };
    // §8.8 layout under one data root (the demo sandbox: deterministic
    // and idempotent, like the other demos).
    let root = std::path::PathBuf::from("target/provision-demo");
    let _ = std::fs::remove_dir_all(&root);
    let store = store_at(&root);

    // --- Phase 0 — first boot: no book → the captive portal rises. ---
    match store.load_provision() {
        Ok(None) => {}
        Ok(Some(_)) => return fail("first boot found a book".into()),
        Err(e) => return fail(format!("first boot load: {e}")),
    }
    let empty = ProvisionConfig::default();
    let mut joiner = JoinSupervisor::new();
    provision_join(&empty, &mut joiner);
    let mut view = sim::DemoJoinView::new();
    let mut bus = EventBus::new();
    if let Err(e) = joiner.sync(&mut view, &mut bus) {
        return fail(format!("first-boot sync: {e}"));
    }
    if !view.portal || !view.join_calls.is_empty() {
        return fail(format!(
            "first boot must portal, not join (portal={} joins={:?})",
            view.portal, view.join_calls
        ));
    }
    if !bus
        .events()
        .iter()
        .any(|e| matches!(e, EngineEvent::PortalActivated { .. }))
    {
        return fail("the first-boot portal rise is not audible".into());
    }

    // --- Phase 1 — portal submission folds into the book, owner-only. ---
    let submission = PortalSubmission {
        wifi: vec![
            (
                sim::DEMO_JOIN_SSID.to_string(),
                "pw-mesh-home".to_string(),
                false,
            ),
            ("neighbor-guest".to_string(), String::new(), true),
        ],
        crack_backend_key: Some("wpa-sec-key".to_string()),
        webhook_url: Some("https://example.invalid/hook".to_string()),
        preset: Some("home_lab".to_string()),
        arms: Preset::HomeLab.arms(),
    };
    let config = match submission.to_config() {
        Ok(c) => c,
        Err(e) => return fail(format!("submission invalid: {e}")),
    };
    if config.saved_ssids() != vec![sim::DEMO_JOIN_SSID, "neighbor-guest"] {
        return fail("submission lost join priority".into());
    }
    if let Err(e) = store.save_provision(&config) {
        return fail(format!("save: {e}"));
    }
    // §11 item 7: the credential-bearing book is owner-only at rest.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let file_mode = std::fs::metadata(store.provision_path())
            .expect("meta")
            .mode()
            & 0o777;
        let dir_mode = std::fs::metadata(root.join("state")).expect("meta").mode() & 0o777;
        if file_mode != 0o600 || dir_mode != 0o700 {
            return fail(format!(
                "provision book not owner-only (file={:o} dir={:o})",
                file_mode, dir_mode
            ));
        }
    }
    match store.load_provision() {
        Ok(Some(back)) if back == config => {}
        Ok(other) => return fail(format!("book does not round-trip: {other:?}")),
        Err(e) => return fail(format!("reload: {e}")),
    }

    // --- Phase 2 — the saved book suppresses the portal; STA joins. ---
    let mut joiner2 = JoinSupervisor::new();
    provision_join(&config, &mut joiner2);
    let mut view2 = sim::DemoJoinView::new();
    let mut bus2 = EventBus::new();
    // The JoinLedger folds this run's join events into the gate state
    // the status doc reports (same discipline as the lab demo).
    let join_ledger = Arc::new(Mutex::new(JoinLedger::default()));
    {
        let sink = join_ledger.clone();
        bus2.subscribe(move |event: &EngineEvent| {
            sink.lock().expect("join ledger").consume(event);
        });
    }
    if let Err(e) = joiner2.sync(&mut view2, &mut bus2) {
        return fail(format!("provisioned sync: {e}"));
    }
    if view2.connected.as_deref() != Some(sim::DEMO_JOIN_SSID) {
        return fail(format!(
            "saved book did not join (connected={:?})",
            view2.connected
        ));
    }
    if view2.portal
        || bus2
            .events()
            .iter()
            .any(|e| matches!(e, EngineEvent::PortalActivated { .. }))
    {
        return fail("the saved book must suppress the portal".into());
    }
    let join_state = join_ledger.lock().expect("join ledger").state().clone();
    if !join_state.is_joined() {
        return fail("the join fold never opened the gate".into());
    }

    // --- Phase 3 — operator surfaces: identity-only webhook + status. ---
    // The webhook payload is exactly three identity keys — a credential
    // has nowhere to land, whatever the source event carries.
    let crack = bus2
        .events()
        .iter()
        .find(|e| matches!(e, EngineEvent::JoinSucceeded { .. }))
        .expect("join event");
    let payload = match WebhookPayload::from_event(crack) {
        Some(p) => p,
        None => return fail("the join is not webhook-worthy".into()),
    };
    let payload_json = serde_json::to_value(&payload).expect("payload json");
    let mut keys: Vec<&str> = payload_json
        .as_object()
        .expect("object")
        .keys()
        .map(|k| k.as_str())
        .collect();
    keys.sort_unstable();
    if keys != ["detail", "event", "subject"] || payload.subject != sim::DEMO_JOIN_SSID {
        return fail(format!("webhook payload not identity-only (keys={keys:?})"));
    }

    // The maintenance UI contract: the status doc projects the books
    // and NEVER echoes the provision book's secrets (§8.6 hygiene).
    let persona = PetPersona {
        policy: config.pet_policy_or_default(),
        weights: config.reward_weights_or_default(),
        ..Default::default()
    };
    for ev in bus.events().iter().chain(bus2.events()) {
        if let Err(e) = store.audit(ev) {
            return fail(format!("audit: {e}"));
        }
    }
    let doc = match StatusDoc::collect(&store, &join_state, &persona.state, 10) {
        Ok(d) => d,
        Err(e) => return fail(format!("status collect: {e}")),
    };
    let status_json = doc.to_json().expect("status json");
    let page = render_status_page(&doc);
    let portal_page = render_portal_page(&config.saved_ssids());
    for secret in ["pw-mesh-home", "wpa-sec-key", "example.invalid"] {
        for surface in [&status_json, &page, &portal_page] {
            if surface.contains(secret) {
                return fail(format!("a served surface leaked {secret:?}"));
            }
        }
    }
    if !doc.joined || !doc.provisioned || doc.audit_tail.is_empty() {
        return fail(format!("status doc wrong ({doc:?})"));
    }
    // The portal page shows saved SSIDs by name — and the arm/preset
    // vocabulary with its warnings (checked structurally in tests).
    if !portal_page.contains(sim::DEMO_JOIN_SSID) {
        return fail("the portal page hides saved networks".into());
    }

    // stdout JSONL surface: this run's event stream + the served docs.
    for event in bus.events().iter().chain(bus2.events()) {
        let line = serde_json::to_string(event).expect("event serialization");
        println!("{line}");
    }
    println!(
        "{{\"webhook\":{}}}",
        serde_json::to_string(&payload).expect("payload serialization")
    );
    println!(
        "{{\"status\":{}}}",
        serde_json::to_string(&doc).expect("doc serialization")
    );

    eprintln!(
        "provision ok: first_boot_portal=yes saved={} arms={} joined={} owner_only=yes webhook_keys=3 status=identity_only",
        config.saved_ssids().len(),
        config.arms.len(),
        sim::DEMO_JOIN_SSID
    );
    ExitCode::SUCCESS
}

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
        Some("pet") => cmd_pet(),
        Some("provision") => cmd_provision(),
        Some("validate") => cmd_validate(),
        Some("help") | Some("-h") | Some("--help") => {
            println!(
                "usage: wifikitty [sim|capture|reward|engine|lab|pet|provision|validate|help]"
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command `{other}` (try: wifikitty help)");
            ExitCode::FAILURE
        }
    }
}
