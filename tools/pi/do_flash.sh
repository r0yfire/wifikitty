#!/bin/zsh
# One-shot SD flash for the Pi Zero W acceptance re-image.
# Run interactively in Terminal (needs sudo + disk access):  zsh tools/pi/do_flash.sh
# Env: WFK_PI_IMG (image path), WFK_PI_DISK (SD device, default /dev/disk2).
set -u
SCRIPT_DIR=${0:A:h}
IMG=${WFK_PI_IMG:-$SCRIPT_DIR/2026-12-30-raspios-trixie-armhf-lite.img.xz}
DISK=${WFK_PI_DISK:-/dev/disk2}
[ -f "$IMG" ] || { echo "ERROR: image not found: $IMG (set WFK_PI_IMG — see README.md)"; exit 1; }

diskutil unmountDisk "$DISK" 2>/dev/null
echo "Writing image to SD card... you will be asked for your password."
echo "It takes a few minutes and is silent; press Ctrl+T during the write to see progress."
xz -dc "$IMG" | sudo dd of=/dev/rdisk${DISK#/dev/disk} bs=4m
rc=$?
if [ $rc -eq 0 ]; then sync && echo FLASH-OK && exit 0; fi
echo "rdisk route failed (rc=$rc) - retrying via $DISK..."
xz -dc "$IMG" | sudo dd of="$DISK" bs=1m
rc=$?
if [ $rc -eq 0 ]; then sync && echo FLASH-OK && exit 0; fi
echo "FLASH-FAILED rc=$rc - paste this output back"