# Pi Zero W acceptance tooling

Host-side scripts for the §9 final-acceptance flow on the **Pi Zero W v1.1
(ARMv6, 32-bit)** — SD flashing, boot-partition preparation (cloud-init +
dwc2 USB-gadget mode), and the on-device compatibility check that ships the
staged ARMv6 release binary and runs `validate` + `sim` on real hardware.

Promoted from the session staging dir 2026-12-31 (m5-release) so they
survive; every path is now parameterized via environment variables.

## Prerequisites

- macOS host (these are `zsh` scripts driving `diskutil`/`dd`/ssh/scp).
- The Raspberry Pi OS Lite image **is not in the repo** (565 MB):
  `raspios-trixie-armhf-lite` (2026-12-30 build), sha256
  `f5d6287d368daa911385048a40dd5929b2acd16e2ae904bab765d8a1ef82fb2b`.
  Point `WFK_PI_IMG` at it (default: next to these scripts).
- SD card reader at `WFK_PI_DISK` (default `/dev/disk2`).
- SSH key `~/.ssh/id_wifikitty_pi` (override `WFK_PI_SSH_KEY`); its public
  half is baked into `userdata.yaml`.
- Root/disk access needs an **interactive** Terminal session (the sandboxed
  agent shell lacks disk permissions — `flash.log` from 2026-12-30 shows
  both the Imager and raw-`dd` routes failing with `Operation not
  permitted` until run interactively).
- The ARMv6 release binary staged at
  `target/arm-unknown-linux-gnueabihf/release/wifikitty`
  (`cargo zigbuild --quiet --release --target arm-unknown-linux-gnueabihf`).

## Flow

```sh
zsh tools/pi/do_flash.sh        # 1. flash the SD (interactive sudo dd)
zsh tools/pi/fix_bootfs.sh      # 2. boot partition: cloud-init user-data +
                                #    dwc2 peripheral + g_ether + sshd (idempotent)
# ... insert SD, power the Zero W, wait ~1 min for boot ...
sudo zsh tools/pi/set_host_ip.sh # 3. host-side static IP for the gadget link
                                #    (macOS assigns none; the Pi side is
                                #    static 10.0.0.2/24 with no DHCP server)
zsh tools/pi/device_check.sh    # 4. wait for pi@10.0.0.2, verify OS/kernel/
                                #    python, ship + run the binary on-device
```

`flash.sh` is the root-context variant (Raspberry Pi Imager CLI with a
raw-`dd` fallback); `post_flash.sh` is the gentler boot-partition preparer
(it only fills gaps instead of forcing the wifikitty user-data).

## Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `WFK_PI_IMG` | `<this dir>/2026-12-30-raspios-trixie-armhf-lite.img.xz` | OS image |
| `WFK_PI_DISK` | `/dev/disk2` | SD card device |
| `WFK_PI_BOOTFS` | `/Volumes/bootfs` | Mounted boot partition |
| `WFK_PI_HOST` | `10.0.0.2` | Device address over the usb0 gadget link |
| `WFK_PI_HOST_SVC` | `Raspberry Pi USB Gadget` | macOS network service for the gadget interface |
| `WFK_PI_HOST_IP` | `10.0.0.1` | Host-side address for the gadget link |
| `WFK_PI_HOST_MASK` | `255.255.255.0` | Netmask for the gadget link |
| `WFK_PI_MAC` | `02:00:00:00:00:02` | Pinned gadget MAC used for arp discovery |
| `WFK_PI_SSH_KEY` | `~/.ssh/id_wifikitty_pi` | SSH identity |

## Link modes

Two ways to run the gadget link — both keep the device discoverable by
its **pinned MAC** (`pi_discovery.zsh`; `device_check.sh` resolves
either mode automatically, `WFK_PI_HOST` forces an address):

- **direct** (default): Pi static `10.0.0.2/24`, host `10.0.0.1/24`
  (`set_host_ip.sh`). Deterministic; no internet on the Pi.
- **sharing**: macOS *Internet Sharing* — System Settings → General →
  Sharing → Internet Sharing: share your uplink (**WiFi or Ethernet**;
  the acceptance rig shares Ethernet `en0`) to the **gadget** interface
  (macOS lists it under its current USB-descriptor name — see the
  caveat below), then `zsh tools/pi/set_link_mode.sh sharing`
  switches the Pi profile to DHCP (the Pi then gets address + NAT + DNS
  from the Mac — `apt` works). `set_link_mode.sh direct` switches back.
  Enable sharing in the GUI **before** running the switch (DHCP needs a
  server).

Naming caveat (observed 2026-12-31): the gadget's USB descriptors can
change across power cycles — the same device enumerated as
"Raspberry Pi USB Gadget" (VID 0x2e8a) after a flash and as
"RNDIS/Ethernet Gadget" (VID 0x0525) after a cold boot, same en8 and
same MACs. All tools resolve the link by its **pinned MACs** (host
side `02:00:00:00:00:01`, device side `02:00:00:00:00:02`), never by
port name. Also: do NOT toggle the network service (disable/enable) to
"refresh" the interface — the cycle took the live RNDIS interface down
(no carrier until the device was power-cycled); `set_host_ip.sh`'s
ifconfig force-apply is the supported refresh.

### Troubleshooting: gadget does not re-enumerate after a power cycle

Observed 2026-12-31: after the service-toggle incident above, a
power-cycle left the Pi absent from the USB bus for 15+ minutes (bus
level, not just the network layer). Discriminators, in order:

- **Pi LEDs**: red PWR lit = power present; green ACT blinking =
  booting (erratic blinking right after an unclean pull can be ext4
  journal recovery — allow 5–10 min). No LED life = power/cable/port.
- **Different Mac USB port** (direct, no hub): a specific port can stay
  wedged after interface trouble while the rest of the bus keeps
  working.
- **Hot-plugged HATs**: a HAT added while powered can drag a rail down
  — remove it and power-cycle to isolate.
- **Deterministic fallback**: re-flash (`do_flash.sh` →
  `fix_bootfs.sh`) — the hardened provisioning rebuilds the device from
  a bare image (proven 2026-12-31). Needs the owner's interactive
  Terminal (`sudo dd`).
- **Known-good image cross-check** (owner, 2027-01-02): the pwnagotchi
  image "works well with the USB gadget" on this exact Zero W hardware —
  it enumerates and brings up its gadget link out of the box. Raw reflash
  only (`WFK_PI_IMG=<pwnagotchi.img.xz> zsh tools/pi/do_flash.sh`, *no*
  `fix_bootfs.sh` — it is not cloud-init based, so the gate's user-data
  check does not apply). Use as a discriminator: pwnagotchi enumerates
  but ours doesn't → our card/config is the suspect; neither enumerates
  → hardware/cable/port. (Our stack already borrows pwnagotchi's
  `/etc/modprobe.d/g_ether.conf` trick — see fix_bootfs 2b.)
- **Definitive diagnosis without USB**: the GPIO serial console
  (`console=serial0,115200` is already in cmdline.txt) + a 3.3 V USB-TTL
  adapter shows boot/panic/gadget-binding directly.

## Card integrity: single writer + byte gate (anti-recurrence rule)

Added 2026-12-31 after four gadget-enumeration incidents following
reboots/config changes. The rule, so "the config is wrong" is never an
unverifiable claim again:

1. **Single writer**: every write to the card goes through
   `fix_bootfs.sh` (idempotent). No ad-hoc edits to `cmdline.txt` /
   `config.txt` / `user-data` on a mounted card.
2. **Byte gate**: `verify_bootfs.sh` is read-only and checks
   boot-critical state against the repo's golden sources — cmdline is a
   single LF-terminated line with no CR and all required tokens
   (`modules-load=dwc2,g_ether`, both pinned MAC params); exactly one
   active `dr_mode=peripheral`, zero active `dr_mode=host`; E-ink
   `dtparam` lines present once each; `user-data` sha256 identical to
   `userdata.yaml`. `fix_bootfs.sh` now runs the gate itself and
   refuses to eject on failure.
3. **Handoff gate**: run `zsh tools/pi/verify_bootfs.sh` before any Pi
   reboot or handoff; `BOOTFS-OK` or the card does not go in the Pi.
4. **Host-side changes never require touching the card**: interface
   refresh is `set_host_ip.sh`'s ifconfig force-apply only (no service
   toggling); the Pi re-applies its own config every boot via
   `wifikitty-gadget.service`.

Audit 2026-12-31 (post-incident, card in reader): gate passed
`BOOTFS-OK` — the card's boot-critical contents were intact through the
incident (user-data sha256 `94a08df7…` identical to the repo source),
so that incident's evidence points away from card contents; the re-flash
below is for determinism, and the gate makes the next occurrence
diagnosable in one second.

The gate proved itself on its first run the same day: on the freshly
flashed card it FAILED on the two E-ink `dtparam` lines — they had only
ever existed as a hand-append to the old acceptance card, never codified
in the writer, so a fresh flash silently lacked them. Exactly the drift
class the single-writer rule exists to prevent. `fix_bootfs.sh` now
appends them idempotently (section 2d); re-run → `BOOTFS-OK` → ejected.
(Side evidence: `dtoverlay=nospi10` appears on the fresh flash too — it
ships with the image and was never a local edit.)

**Black box (added the same day):** every boot, `wifikitty-gadget-up.sh`
also dumps USB-gadget state — UDC binding (`/sys/class/udc`), netdevs,
NM state, kernel usb lines — to `WIKIFITY-DIAG.txt` on the FAT boot
partition. The card carries its own evidence: after any boot, seat it in
the reader and the device-side truth (did dwc2 bind? is usb0 up?) is
readable from macOS without a network. Corollary rule: **a first boot
gets 10 undisturbed minutes** — fsck + rootfs resize + cloud-init are
slow on a Zero W, and a single `[FAILED]` line (e.g. the cosmetic
NetworkManager-dispatcher hook runner, which blocks neither boot nor
networking) is not a reason to pull power. An interrupted first boot
leaves no provision stamp and no diag — i.e. no evidence, which is the
one state we now refuse to boot into.

**Provenance guard (added 2027-01-02):** the gate's second real catch
came from inspection, not luck. The card that had *successfully*
provisioned — stamp + black-box diag on the FAT, device side proven
healthy by its own testimony (`dwc2 ... bound driver g_ether`,
`g_ether ready`, `usb0 ... 02:00:00:00:00:02 <NO-CARRIER,...,UP>` =
gadget bound and waiting for a host that never came) — was later found
with its `cmdline.txt` hand-edited: the *old* card's
`root=PARTUUID=fbbc1268-02` substituted for the image's
`9c0f42e6-02` (verified against the pinned image's own cmdline), the
image's `resize` token dropped, zero (1980) FAT timestamp — an ad-hoc
edit from an earlier cycle that the token-prefix gate could not see
(the `root=PARTUUID=` prefix was still present). Left alone, the next
boot would have kernel-panicked on an unmountable root. Fixes:
`fix_bootfs.sh` now records `WIKIFITY-PROVENANCE` (sha256 of
cmdline/config/user-data *as written*); `verify_bootfs.sh` rejects any
post-write drift of those files. Rule, restated and now mechanical:
boot files are never hand-edited — every change goes through the single
writer, and the gate proves the card still matches what it wrote.

## Status (2026-12-31)

The acceptance SD was provisioned (trixie armhf, cloud-init user `pi`).

**The dwc2 gadget now enumerates.** Root cause of the 2026-12-30/31
non-enumeration: `cmdline.txt` lacked `modules-load=dwc2,g_ether` — the
`dtoverlay=dwc2,dr_mode=peripheral` line alone loads the dwc2 *controller*
but not the USB gadget *function* driver, and that append lived only in
`post_flash.sh` while `fix_bootfs.sh` merely printed cmdline.txt.
`fix_bootfs.sh` is now self-contained for the full gadget stack (e6f320e:
overlay + `modules-load=dwc2,g_ether` + ssh enable file, idempotent,
single-line-safe). Host-side proof: macOS enumerates **"Raspberry Pi USB
Gadget"** and creates the RNDIS interface (`en8`, 100baseTX, RUNNING).

Host side is configured (2026-12-31): `set_host_ip.sh` force-applies the
address — `networksetup -setmanual` alone persisted the config without
applying it (`en8` stayed addressless/`inactive` until `ifconfig … up`,
e132544). The Pi side never configured `usb0` (the gadget enumerated,
but no ARP response): cloud-init's `runcmd` is once-per-instance and the
first acceptance boot evidently did not run it against the wifikitty
user-data.

`userdata.yaml` is therefore hardened and aligned with the pwnagotchi
production setup (references comparison, 2026-12-31):

- the provision script waits for `usb0` (g_ether can bind after
  cloud-init), creates/updates the NM profile idempotently, activates
  it, installs an every-boot oneshot (`wifikitty-gadget.service`),
  enables sshd, and stamps `/boot/firmware/WIKIFITY-PROVISIONED` so the
  HOST can verify from macOS without ssh (full log:
  `/var/log/wifikitty-provision.log`);
- gadget MACs are pinned (`g_ether.dev_addr/host_addr` kernel cmdline
  params + `/etc/modprobe.d/g_ether.conf` mirror): g_ether draws random
  MACs per boot otherwise, and macOS would see a new USB device every
  reboot;
- pwnagotchi's unit-address convention (`10.0.0.2`) matches ours; their
  `rpi: enable_usb_gadget` cloud-init module is deliberately NOT used —
  `fix_bootfs.sh` owns the boot side (proven: the gadget enumerated),
  and a duplicate `dtoverlay=dwc2` is a risk.

The deterministic re-flash cycle ran clean 2026-12-31 and
**`device_check.sh` now passes end-to-end**: reachable in ~5 s,
`validate` rc=0 (15-action catalog), `sim` rc=0, and the run is
**byte-identical between the x86-64 host and the ARMv6 device**
(stdout: 38 JSONL events; stderr: the `sim ok` + `parity ok`
summaries) — deterministic end-to-end parity on real hardware
(kernel 6.18.65+rpt-rpi-v6 armv6l, trixie, Python 3.13.5, usb0 UP
10.0.0.2/24 with the pinned MAC). Two fixes were needed en route:
the MAC pinning above, and a zsh word-splitting bug in
`device_check.sh` itself (`$SSH "…"` never splits in zsh, so the
probe loop exec'd one giant command name and reported "pi not
reachable" against a live link — now a function + BatchMode).