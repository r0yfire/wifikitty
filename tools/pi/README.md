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
| `WFK_PI_SSH_KEY` | `~/.ssh/id_wifikitty_pi` | SSH identity |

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

Remaining for end-to-end (carry-forward §11 item 1): the host side needs
a static IP in-subnet — `set_host_ip.sh` (interactive sudo; there is no
DHCP server on the link) — and the Pi side must hold `10.0.0.2/24` on
`usb0` (cloud-init `runcmd`; verify on the device with
`ip -br addr show usb0`). Then `device_check.sh` closes the §11
item 1/2 path with on-device `validate` + `sim` evidence.