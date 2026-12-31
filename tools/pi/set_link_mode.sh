#!/bin/zsh
# Switch the Pi-side usb0 NetworkManager profile between the two
# acceptance link modes (the device is re-discoverable either way via
# its pinned gadget MAC — see pi_discovery.zsh):
#
#   direct   — static 10.0.0.2/24; host holds 10.0.0.1/24
#              (set_host_ip.sh). Deterministic; no macOS GUI needed.
#   sharing  — DHCP; pair with macOS Internet Sharing
#              (System Settings → Sharing: WiFi → "Raspberry Pi USB
#              Gadget"). The Pi then gets its address, NAT, DNS and NTP
#              from the Mac (apt works). Enable sharing FIRST, then run
#              this — DHCP has no server before that.
#
# Usage: zsh tools/pi/set_link_mode.sh direct|sharing
# The reconfigure drops the ssh session underneath: the change runs
# detached (setsid) on the device, then this script waits for the
# return and reports the new address (plus an internet check in
# sharing mode). Env: WFK_PI_SSH_KEY, WFK_PI_HOST (force target),
# WFK_PI_MAC (pinned gadget MAC, default 02:00:00:00:00:02).
set -u
SCRIPT_DIR=${0:A:h}
source "$SCRIPT_DIR/pi_discovery.zsh"
MODE=${1:-}
KEY=${WFK_PI_SSH_KEY:-$HOME/.ssh/id_wifikitty_pi}
[ "$MODE" = direct ] || [ "$MODE" = sharing ] || { echo "usage: $0 direct|sharing"; exit 1; }
# zsh does not word-split: use a function, not a prebuilt command string.
try_ssh() { ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -i "$KEY" "pi@$1" "$2"; }

HOST=$(resolve_pi_host)
if [ "$MODE" = sharing ]; then
  REMOTE_CHG='nmcli connection modify gadget ipv4.method auto ipv4.addresses "" ipv4.gateway "" ipv4.dns "" ipv6.method auto; nmcli connection up gadget'
else
  REMOTE_CHG='nmcli connection modify gadget ipv4.method manual ipv4.addresses 10.0.0.2/24 ipv4.gateway "" ipv4.dns "" ipv6.method link-local; nmcli connection up gadget'
fi

echo "== switching $HOST to '$MODE' (change runs detached on the device)…"
try_ssh "$HOST" "setsid sh -c '$REMOTE_CHG' >/tmp/wifikitty-linkmode.log 2>&1 </dev/null & echo SCHEDULED" 2>/dev/null \
  || echo "(session dropped as expected — the reconfigure kills ssh)"

echo "== waiting for the device to come back…"
NEW=""
for i in $(seq 1 36); do
  sleep 5
  for CAND in $(pi_candidates); do
    if try_ssh "$CAND" true >/dev/null 2>&1; then NEW=$CAND; break; fi
  done
  [ -n "$NEW" ] && break
done
if [ -z "$NEW" ]; then
  echo "ERROR: device did not come back within ~3 min."
  [ "$MODE" = sharing ] && echo "hint: ensure Internet Sharing (WiFi → Raspberry Pi USB Gadget) is ON, then re-run."
  echo "on-device log if a link exists: /tmp/wifikitty-linkmode.log; else re-seat/power-cycle the Pi."
  exit 1
fi
echo "== LINK-MODE-OK mode=$MODE device back at $NEW"
if [ "$MODE" = sharing ]; then
  try_ssh "$NEW" 'ip -br addr show usb0; ip route | head -3; ping -c1 -W2 1.1.1.1 >/dev/null 2>&1 && echo INTERNET-OK || echo INTERNET-FAIL; getent hosts deb.debian.org >/dev/null 2>&1 && echo DNS-OK || echo DNS-FAIL'
fi
