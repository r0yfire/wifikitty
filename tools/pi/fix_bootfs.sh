#!/bin/zsh
# Fix bootfs after flash: replace the image's stock cloud-init user-data
# with the wifikitty provisioning (tools/pi/userdata.yaml), force dwc2
# peripheral (gadget) mode. Idempotent. Re-ejects when done.
# Env: WFK_PI_BOOTFS (default /Volumes/bootfs), WFK_PI_DISK (default /dev/disk2).
set -u
SCRIPT_DIR=${0:A:h}
B=${WFK_PI_BOOTFS:-/Volumes/bootfs}
DISK=${WFK_PI_DISK:-/dev/disk2}
if [ ! -d "$B" ]; then diskutil mount ${DISK}s1 || { echo "ERROR: mount failed"; exit 1; }; fi
echo "== before: user-data head"; head -3 "$B/user-data" 2>/dev/null
echo "== before: dwc2 lines"; grep -n "dwc2" "$B/config.txt"
# 1) wifikitty cloud-init user-data (pi user, key auth, usb0 10.0.0.2/24, sshd)
cp "$SCRIPT_DIR/userdata.yaml" "$B/user-data"
echo "== user-data replaced: $(wc -c < "$B/user-data") bytes"
# 2) dwc2: neutralize host mode, force peripheral
if grep -qE "^dtoverlay=dwc2,dr_mode=host" "$B/config.txt"; then
  sed -i '' 's|^dtoverlay=dwc2,dr_mode=host$|#dtoverlay=dwc2,dr_mode=host|' "$B/config.txt"
  echo "config.txt: commented dr_mode=host"
fi
if ! grep -qE "^dtoverlay=dwc2,dr_mode=peripheral" "$B/config.txt"; then
  printf '\n# wifikitty: USB gadget (RNDIS) device mode for Zero W\ndtoverlay=dwc2,dr_mode=peripheral\n' >> "$B/config.txt"
  echo "config.txt: appended dr_mode=peripheral"
fi
# 3) verify everything
echo "== after: dwc2 lines"; grep -n "dwc2" "$B/config.txt"
echo "== after: cmdline"; cat "$B/cmdline.txt"
echo "== after: user-data head"; head -4 "$B/user-data"
ls -la "$B/ssh" "$B/user-data" "$B/meta-data" 2>&1
sync
diskutil eject "$DISK" && echo FIXED-AND-EJECTED