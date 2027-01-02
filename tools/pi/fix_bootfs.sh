#!/bin/zsh
# Fix bootfs after flash: replace the image's stock cloud-init user-data
# with the wifikitty provisioning (tools/pi/userdata.yaml), force dwc2
# peripheral (gadget) mode, load the g_ether gadget function at boot,
# and enable sshd. SELF-CONTAINED: this single script guarantees the
# gadget can enumerate — the dwc2 overlay alone loads the controller but
# NOT the USB gadget function driver (a missing modules-load=dwc2,g_ether
# in cmdline.txt is exactly why the gadget failed to enumerate on
# 2026-12-31). Idempotent. Re-ejects when done.
# Env: WFK_PI_BOOTFS (default /Volumes/bootfs), WFK_PI_DISK (default /dev/disk2),
# WFK_GADGET_DEV_MAC / WFK_GADGET_HOST_MAC (stable gadget MACs, see 2b).
set -u
SCRIPT_DIR=${0:A:h}
B=${WFK_PI_BOOTFS:-/Volumes/bootfs}
DISK=${WFK_PI_DISK:-/dev/disk2}
# Stable gadget MACs (see 2b): g_ether draws random MACs per boot without
# parameters; macOS would then see a new USB device (new enX) every reboot
# and the saved network-service config would detach. Kernel cmdline params
# are the only mechanism that applies to cmdline's modules-load (which
# bypasses /etc/modprobe.d — that is userspace kmod only); userdata.yaml
# mirrors the same values into /etc/modprobe.d/g_ether.conf for userspace
# reloads (pwnagotchi ships that file for the same reason).
WFK_GADGET_DEV_MAC=${WFK_GADGET_DEV_MAC:-02:00:00:00:00:02}
WFK_GADGET_HOST_MAC=${WFK_GADGET_HOST_MAC:-02:00:00:00:00:01}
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
# 2b) load the gadget FUNCTION driver at boot — the overlay alone does not
# (this was the 2026-12-31 enumeration failure) — and pin the stable gadget
# MACs via kernel params; cmdline.txt stays one line.
LINE=$(cat "$B/cmdline.txt")
case "$LINE" in
  *modules-load=dwc2,g_ether*) echo "cmdline.txt: modules-load already present" ;;
  *) LINE="$LINE modules-load=dwc2,g_ether"
     echo "cmdline.txt: appending modules-load=dwc2,g_ether" ;;
esac
case "$LINE" in
  *g_ether.dev_addr=*) echo "cmdline.txt: gadget MAC params already present" ;;
  *) LINE="$LINE g_ether.dev_addr=$WFK_GADGET_DEV_MAC g_ether.host_addr=$WFK_GADGET_HOST_MAC"
     echo "cmdline.txt: appending gadget MAC params" ;;
esac
printf '%s\n' "$LINE" > "$B/cmdline.txt"
[ "$(wc -l < "$B/cmdline.txt")" -le 1 ] && echo "cmdline.txt: single-line OK" || { echo "ERROR: cmdline.txt multiline"; exit 1; }
# 2c) enable sshd on first boot (belt-and-braces with the cloud-init runcmd)
[ -f "$B/ssh" ] && echo "ssh: present" || { : > "$B/ssh"; echo "ssh: created"; }
# 2d) E-ink HAT enablement (SPI + I2C1). Codified 2026-12-31 after the byte
# gate caught a fresh flash missing these lines: they had only ever been
# hand-appended to the acceptance card, never written by this script —
# exactly the drift the single-writer rule exists to prevent. Idempotent.
for tok in 'dtparam=spi=on' 'dtparam=i2c_arm=on'; do
  if ! grep -qE "^${tok}" "$B/config.txt"; then
    printf '%s\n' "$tok" >> "$B/config.txt"
    echo "config.txt: appended $tok (E-ink HAT)"
  fi
done
# 2e) provenance record: sha256 of every boot-critical file AS WRITTEN by
# this single writer. verify_bootfs.sh rejects post-write drift of these
# files — added 2027-01-02 after the hand-edited-cmdline incident (old
# card's root=PARTUUID substituted for the image's, image's `resize`
# token dropped, zero FAT timestamp) which the token-prefix gate could
# not see. Idempotent: rewritten on every run.
{
  echo "# wifikitty bootfs provenance — written by fix_bootfs.sh (single writer)"
  echo "# $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  for f in cmdline.txt config.txt user-data; do
    shasum -a 256 "$B/$f"
  done
} > "$B/WIKIFITY-PROVENANCE"
echo "provenance: WIKIFITY-PROVENANCE recorded ($(grep -c . "$B/WIKIFITY-PROVENANCE" | tr -d ' ') nonblank lines)"
# 3) verify everything
echo "== after: dwc2 lines"; grep -n "dwc2" "$B/config.txt"
echo "== after: cmdline"; cat "$B/cmdline.txt"
echo "== after: user-data head"; head -4 "$B/user-data"
ls -la "$B/ssh" "$B/user-data" "$B/meta-data" 2>&1
# 4) hard gate: byte-level verification (verify_bootfs.sh) must pass before
#    the card is declared done — added 2026-12-31 after repeated
# "config looks right but gadget never enumerates" incidents. No eject, no
# FIXED-AND-EJECTED, on failure.
if ! zsh "$SCRIPT_DIR/verify_bootfs.sh" "$B"; then
  echo "ERROR: bootfs gate FAILED — card left mounted, NOT ejected"
  exit 1
fi
sync
diskutil eject "$DISK" && echo FIXED-AND-EJECTED