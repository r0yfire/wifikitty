# Hardware (canonical — v0.1.0 release candidate)

> Target hardware and the toolchain baseline were decided 2026-12-30 in
> [`adr/0009-target-hardware-and-language.md`](adr/0009-target-hardware-and-language.md).
> All engine logic is host-proven (unit + integration + contract tests, CI
> green); **on-device work is final acceptance only** (§9 /
> `PROJECT_PLAN.md` §11 items 1–2).

## Target (ADR-0009, accepted)

| Item | Value |
| --- | --- |
| Board | **Raspberry Pi Zero W** v1.1 (ARMv6, 32-bit; Zero 2 W accepted as a drop-in faster variant) |
| OS | Raspberry Pi OS Lite, 32-bit (bookworm baseline per ADR-0009; the acceptance SD was provisioned trixie armhf with cloud-init user `pi`, 2026-12-30) |
| Python | 3.11+ for plugin host + tools |
| Rust | stable; CI cross-checks `arm-unknown-linux-gnueabihf` (ARMv6); release binaries built with `cargo zigbuild --release --target arm-unknown-linux-gnueabihf` |
| Radio | onboard brcmfmac — **single radio**: monitor/managed phases are time-sliced on one interface; optional USB monitor adapter restores concurrency via `main.capture_iface` |

## Known ceilings (from the survey evidence)

- Small curated wordlists + rate-limited brute force only; **no on-device
  handshake cracking** — crack sync goes to a server / off-device worker
  (ADR-0004). The wpa-sec backend is contract-tested against a fake HTTP
  server on the host; the device-side TLS binding lands at acceptance.
- Template-first pet; passive-first presets; Rust-native KB-scale bandits
  (no numpy-class dependencies on-device).
- Bandit/pet learning stays in Rust core to respect the Zero W's memory.

## Verification status

- `cargo check --target arm-unknown-linux-gnueabihf` passes in CI and on
  the dev host; the release binary builds clean via `cargo zigbuild` and is
  staged at `target/arm-unknown-linux-gnueabihf/release/wifikitty`.
- Every milestone's exit demo (`sim`/`engine`/`capture`/`reward`/`lab`/
  `pet`/`provision`) runs hardware-free on the host with byte-stable exit
  lines — the hardware demos reuse the same seams with real drivers bound.
- **Pending (pi-final-acceptance):** the dwc2 peripheral gadget does not
  yet enumerate (RNDIS) on the acceptance board — §11 item 1; device-side
  bindings (monitor driver, STA/portal, ARP, service connector, exfil,
  e-ink HAT, TLS transport) and the real-hardware §9-M1/M3/M4 exit demos.