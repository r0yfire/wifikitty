#!/bin/zsh
# Post-flash preparation of the RPi OS trixie boot partition for wifikitty:
#  - ensure cloud-init user-data present (imager injects it; the dd fallback
#    gets tools/pi/userdata.yaml copied here)
#  - enable USB gadget mode (dwc2 overlay + g_ether module) for the RNDIS usb0 link
#  - enable sshd on first boot
# Idempotent. Run as normal user after flash completes.
# Env: WFK_PI_BOOTFS (default /Volumes/bootfs), WFK_PI_DISK (default /dev/disk2).
set -u
SCRIPT_DIR=${0:A:h}
B=${WFK_PI_BOOTFS:-/Volumes/bootfs}
DISK=${WFK_PI_DISK:-/dev/disk2}

if [ ! -d "$B" ]; then
  diskutil mount ${DISK}s1 || { echo "ERROR: cannot mount bootfs"; exit 1; }
fi
[ -d "$B" ] || { echo "ERROR: bootfs not mounted"; exit 1; }
echo "== bootfs: $B"

# 1) cloud-init user-data (dd-fallback replication of imager injection)
if [ ! -f "$B/user-data" ]; then
  cp "$SCRIPT_DIR/userdata.yaml" "$B/user-data"
  [ -f "$B/meta-data" ] || : > "$B/meta-data"
  echo "user-data: copied from tools/pi/userdata.yaml"
else
  echo "user-data: present ($(wc -c < "$B/user-data") bytes)"
fi

# 2) USB gadget: dwc2 overlay + g_ether module
if grep -qE "^dtoverlay=dwc2" "$B/config.txt"; then
  echo "config.txt: dtoverlay=dwc2 already present"
else
  printf '\n# wifikitty: USB gadget (RNDIS) mode for Pi Zero W\ndtoverlay=dwc2\n' >> "$B/config.txt"
  echo "config.txt: appended dtoverlay=dwc2"
fi

LINE=$(cat "$B/cmdline.txt")
case "$LINE" in
  *modules-load=dwc2,g_ether*) echo "cmdline.txt: modules-load already present" ;;
  *) printf '%s modules-load=dwc2,g_ether\n' "$LINE" > "$B/cmdline.txt"
     echo "cmdline.txt: appended modules-load=dwc2,g_ether" ;;
esac
# sanity: must still be exactly one line
[ "$(wc -l < "$B/cmdline.txt")" -le 1 ] && echo "cmdline.txt: single-line OK" || { echo "ERROR: cmdline.txt multiline"; exit 1; }

# 3) enable sshd on first boot
[ -f "$B/ssh" ] && echo "ssh: present" || { : > "$B/ssh"; echo "ssh: created"; }

sync
echo "== final bootfs listing:"; ls "$B" | head -20
echo "== content checks:"; grep -c dwc2 "$B/config.txt"; cat "$B/cmdline.txt"
echo READY-FOR-PI-BOOT