#!/bin/zsh
# Flash RPi OS Lite trixie armhf via the Raspberry Pi Imager CLI (root
# context via osascript), with a raw-dd fallback. Logs to flash.log next
# to this script. Env: WFK_PI_IMG, WFK_PI_DISK (default /dev/disk2).
set -u
SCRIPT_DIR=${0:A:h}
IMG=${WFK_PI_IMG:-$SCRIPT_DIR/2026-12-30-raspios-trixie-armhf-lite.img.xz}
DISK=${WFK_PI_DISK:-/dev/disk2}
SHA=f5d6287d368daa911385048a40dd5929b2acd16e2ae904bab765d8a1ef82fb2b
IMAGER="/Applications/Raspberry Pi Imager.app/Contents/MacOS/rpi-imager"
LOG=$SCRIPT_DIR/flash.log
[ -f "$IMG" ] || { echo "ERROR: image not found: $IMG (set WFK_PI_IMG — see README.md)"; exit 1; }
exec >> "$LOG" 2>&1
echo "=== start $(date) user=$(whoami)"
diskutil unmountDisk "$DISK"
rc=1
if [ -x "$IMAGER" ]; then
  echo "imager rc follows:"
  "$IMAGER" --cli --cloudinit-userdata "$SCRIPT_DIR/userdata.yaml" --sha256 "$SHA" --disable-eject "$IMG" "$DISK"
  rc=$?
  echo "imager-rc=$rc"
fi
if [ $rc -ne 0 ]; then
  echo "=== FALLBACK: raw dd ==="
  diskutil unmountDisk "$DISK"
  xz -dc "$IMG" | dd of=/dev/rdisk${DISK#/dev/disk} bs=4m && sync
  echo "dd-rc=$?"
fi
echo "=== done $(date)"