#!/bin/zsh
# Assign the HOST-side static IPv4 for the Pi Zero W gadget link.
#
# macOS enumerates the dwc2/g_ether gadget but assigns it no address, and
# the Pi side is STATIC 10.0.0.2/24 (tools/pi/userdata.yaml) with no DHCP
# server — so the host needs a manual address in-subnet or the link
# cannot route. REQUIRES SUDO: run from an interactive Terminal.
# Idempotent.
#
# Device resolution is by the pinned HOST-side gadget MAC, NOT by name:
# the hardware-port name drifts with the gadget's USB descriptors
# (observed 2026-12-31: "Raspberry Pi USB Gadget" VID 0x2e8a after a
# flash, then "RNDIS/Ethernet Gadget" VID 0x0525 after a power cycle —
# same device, same en8, same MAC). MAC matching is drift-proof.
#
# 2026-12-31 lesson: do NOT cycle the network service (disable/enable) to
# "refresh" the interface — the toggle took the live RNDIS interface down
# (status: inactive, no carrier) until the device re-enumerated. The
# ifconfig force-apply below is the refresh mechanism.
set -u
IP=${WFK_PI_HOST_IP:-10.0.0.1}
MASK=${WFK_PI_HOST_MASK:-255.255.255.0}
PI=${WFK_PI_HOST:-10.0.0.2}
WANT_MAC=${WFK_GADGET_HOST_MAC:-02:00:00:00:00:01}

# hardware port whose Ethernet Address is WANT_MAC -> its BSD device
DEV=""
_want=${WANT_MAC//:/}
while IFS= read -r line; do
  case "$line" in
    "Device: "*) dev=${line#Device: } ;;
    "Ethernet Address: "*)
      mac=${line#Ethernet Address: }
      mac=${mac//:/}
      if [ "${mac:l}" = "${_want:l}" ]; then DEV=$dev; break; fi
      ;;
  esac
done < <(networksetup -listallhardwareports 2>/dev/null)
[ -n "$DEV" ] || {
  echo "ERROR: no hardware port with Ethernet Address $WANT_MAC"
  echo "       (is the Pi plugged in, powered, and booted? check: networksetup -listallhardwareports)"
  exit 1
}

# best-effort: the network service mapped to that device (for persistence)
SVC=""
prev=""
while IFS= read -r line; do
  if [[ "$line" == *", Device: $DEV)"* ]]; then SVC=${prev#*") "}; break; fi
  prev=$line
done < <(networksetup -listnetworkserviceorder 2>/dev/null)

echo "== gadget device $DEV (host MAC $WANT_MAC); setting $IP/$MASK (sudo required):"
if [ -n "$SVC" ]; then
  echo "== service '$SVC': persisting config (best effort)"
  sudo networksetup -setmanual "$SVC" "$IP" "$MASK" \
    || echo "WARN: setmanual failed — continuing with the live apply"
else
  echo "WARN: no network service maps to $DEV — applying live only (not persisted)"
fi
# Force-apply directly: the service config can sit unapplied (observed
# 2026-12-31 twice) — the live interface keeps no address until ifconfig.
sudo ifconfig "$DEV" inet "$IP" netmask "$MASK" up || { echo "ERROR: ifconfig apply failed"; exit 1; }
sleep 2
echo "== interface state:"
ifconfig "$DEV" | grep -E "inet |status"
if ping -c 2 -t 3 "$PI" >/dev/null 2>&1; then
  echo "HOST-IP-OK $DEV $IP — device reachable at $PI"
else
  echo "HOST-IP-SET $DEV $IP — $PI not answering yet; on the Pi check: ip -br addr show usb0"
fi