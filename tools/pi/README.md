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
                                #    dwc2 peripheral mode + sshd (idempotent)
# ... insert SD, power the Zero W, wait for the usb0 gadget link ...
zsh tools/pi/device_check.sh    # 3. wait for pi@10.0.0.2, verify OS/kernel/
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
| `WFK_PI_SSH_KEY` | `~/.ssh/id_wifikitty_pi` | SSH identity |

## Status (2026-12-31)

The acceptance SD was provisioned (trixie armhf, cloud-init user `pi`);
**the dwc2 peripheral gadget does not yet enumerate (RNDIS)** — fixing
that is the first open task of `pi-final-acceptance` (carry-forward
`PROJECT_PLAN.md` §11 item 1). `userdata.yaml` forces the usb0 link
(10.0.0.2/24 via NetworkManager) and key-only sshd; `fix_bootfs.sh`
commented the image's stock `dr_mode=host` and forced `dr_mode=peripheral`.