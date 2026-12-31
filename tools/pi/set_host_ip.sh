#!/bin/zsh
# Assign the HOST-side static IPv4 for the Pi Zero W gadget link.
#
# macOS enumerates the dwc2/g_ether gadget (hardware port "Raspberry Pi
# USB Gadget", interface e.g. en8) but assigns it no address, and the Pi
# side is STATIC 10.0.0.2/24 (tools/pi/userdata.yaml) with no DHCP
# server — so the host needs a manual address in-subnet or the link
# cannot route. REQUIRES SUDO: run from an interactive Terminal.
# Idempotent.
set -u
SVC=${WFK_PI_HOST_SVC:-"Raspberry Pi USB Gadget"}
IP=${WFK_PI_HOST_IP:-10.0.0.1}
MASK=${WFK_PI_HOST_MASK:-255.255.255.0}
PI=${WFK_PI_HOST:-10.0.0.2}

DEV=$(networksetup -listallhardwareports | grep -A1 -F "Hardware Port: $SVC" | awk '/^Device:/ {print $2}')
[ -n "$DEV" ] || { echo "ERROR: no hardware port named '$SVC' — check: networksetup -listallhardwareports"; exit 1; }
echo "== hardware port '$SVC' -> $DEV; setting $IP/$MASK (sudo required):"
sudo networksetup -setmanual "$SVC" "$IP" "$MASK" || { echo "ERROR: networksetup -setmanual failed"; exit 1; }
# macOS quirk (observed 2026-12-31): the service config can sit unapplied —
# the live interface keeps no address and "status: inactive" until refreshed.
# Force-apply directly and make sure the service is enabled.
sudo networksetup -setnetworkserviceenabled "$SVC" on 2>/dev/null || true
sudo ifconfig "$DEV" inet "$IP" netmask "$MASK" up || { echo "ERROR: ifconfig apply failed"; exit 1; }
sleep 2
echo "== interface state:"
ifconfig "$DEV" | grep -E "inet |status"
if ping -c 2 -t 3 "$PI" >/dev/null 2>&1; then
  echo "HOST-IP-OK $DEV $IP — device reachable at $PI"
else
  echo "HOST-IP-SET $DEV $IP — $PI not answering yet; on the Pi check: ip -br addr show usb0"
fi
