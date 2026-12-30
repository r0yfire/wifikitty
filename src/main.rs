//! wifikitty CLI — M0 skeleton.
//!
//! `wifikitty sim`      run the hardware-free scripted hunt (JSONL events)
//! `wifikitty validate` load + validate the generated action catalog
//! `wifikitty help`     usage

use std::process::ExitCode;

use wifikitty::catalog::Catalog;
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
                // SimEvent serialization is infallible for this data shape.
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("sim") => cmd_sim(),
        Some("validate") => cmd_validate(),
        Some("help") | Some("-h") | Some("--help") => {
            println!("usage: wifikitty [sim|validate|help]");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command `{other}` (try: wifikitty help)");
            ExitCode::FAILURE
        }
    }
}
