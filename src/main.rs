//! wifikitty CLI — M0 skeleton + M3-first engine demo.
//!
//! `wifikitty sim`      run the hardware-free scripted hunt (JSONL events)
//! `wifikitty engine`   run the orchestrator loop over the fake network
//! `wifikitty validate` load + validate the generated action catalog
//! `wifikitty help`     usage

use std::process::ExitCode;

use std::sync::{Arc, Mutex};
use wifikitty::catalog::Catalog;
use wifikitty::dispatch::{RetryPolicy, ScopePolicy};
use wifikitty::engine::{demo_oracle, EngineConfig, Orchestrator, DEFAULT_SCAN_INTERVAL_S};
use wifikitty::event_bus::{EngineEvent, EventBus};
use wifikitty::rewards::RewardLedger;
use wifikitty::sim;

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
    // Three epochs: full sweep, idle tick (intervals not due → cooldown /
    // skip-cracked behavior), then a due rescan.
    let t0 = sim::DEMO_NOW_EPOCH_S;
    for now in [t0, t0 + 1, t0 + DEFAULT_SCAN_INTERVAL_S] {
        if let Err(e) = orch.step(
            &catalog,
            &arms,
            &scope,
            &retry,
            &cfg,
            now,
            &hosts,
            &demo_oracle,
            &mut bus,
        ) {
            eprintln!("engine failed: {e}");
            return ExitCode::FAILURE;
        }
    }
    for event in bus.events() {
        let line = serde_json::to_string(event).expect("event serialization");
        println!("{line}");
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
    eprintln!(
        "engine ok: cracked={} loot={} findings={} xp={}",
        orch.cracked.len(),
        orch.loot.len(),
        orch.findings.len(),
        orch.xp
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("sim") => cmd_sim(),
        Some("engine") => cmd_engine(),
        Some("validate") => cmd_validate(),
        Some("help") | Some("-h") | Some("--help") => {
            println!("usage: wifikitty [sim|engine|validate|help]");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command `{other}` (try: wifikitty help)");
            ExitCode::FAILURE
        }
    }
}
