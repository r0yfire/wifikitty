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
- **Done 2026-12-31 (pi-final-acceptance; §11 items 1–2 CLOSED):** the
  dwc2 peripheral gadget enumerates (root cause: missing
  `modules-load=dwc2,g_ether` in cmdline.txt — `fix_bootfs.sh` is now
  self-contained, e6f320e; cloud-init provisioning hardened and gadget
  MACs pinned, 645a49b); `device_check.sh` passes end-to-end — ssh to
  `pi@10.0.0.2` over the usb0 gadget link, on-device `validate` + `sim`
  rc=0, **byte-identical to the host streams** (kernel
  6.18.65+rpt-rpi-v6 armv6l, trixie, Python 3.13.5).
- **Pending (pi-final-acceptance):** device-side bindings (real monitor
  driver I/O, STA/portal, ARP, service connector, exfil, e-ink HAT, TLS
  transport — §11 item 3) and the real-hardware §9-M1/M3/M4 exit demos.

### Acceptance rig decisions (owner, 2026-12-31)

- Device internet via **macOS Internet Sharing over the gadget link**
  (`tools/pi/set_link_mode.sh sharing`, DHCP) — no STA credentials
  needed for tooling; real target networks come later (owner).
- **No battery/UPS HAT**: M3's battery-aware retry runs on the injected
  `PowerState` seam (recorded as a demo limitation for the RC).
- **No USB monitor adapter**: monitor/managed phases time-slice the
  single onboard brcmfmac radio (`main.capture_iface` unset).
- **E-ink HAT connected to the GPIO header** 2026-12-31 (model TBD —
  HAT-eeprom check pending a clean boot); `dtparam=spi=on` +
  `dtparam=i2c_arm=on` enabled in config.txt.