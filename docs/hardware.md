# Hardware (skeleton — M0)

> Status: placeholder. Target hardware and the toolchain baseline were
> decided 2026-12-30 in
> [`adr/0009-target-hardware-and-language.md`](adr/0009-target-hardware-and-language.md);
> BOM/assembly docs land with M1 hardware bring-up.

## Target (ADR-0009, accepted)

| Item | Value |
| --- | --- |
| Board | **Raspberry Pi Zero W** (Zero 2 W accepted as a drop-in faster variant) |
| OS | Raspberry Pi OS Lite, bookworm, 32-bit |
| Python | 3.11 (bookworm baseline) for plugin host + tools |
| Rust | stable; CI cross-checks `arm-unknown-linux-gnueabihf` (ARMv6) |
| Radio | onboard brcmfmac — **single radio**: monitor/managed phases are time-sliced on one interface; optional USB monitor adapter restores concurrency via `main.capture_iface` |

## Known ceilings (from the survey evidence)

- Small curated wordlists + rate-limited brute force only; **no on-device
  handshake cracking** — crack sync goes to a server / off-device worker
  (ADR-0004).
- Template-first pet; passive-first presets; Rust-native KB-scale bandits
  (no numpy-class dependencies on-device).
- Bandit/pet learning stays in Rust core to respect the Zero W's memory.

## M0 verification status

- `cargo check --target arm-unknown-linux-gnueabihf` passes in CI and on the
  dev host.
- On-device smoke tests start at M1 (radio-driver bring-up).