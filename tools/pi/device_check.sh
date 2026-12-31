#!/bin/zsh
# On-device compatibility check: wait for the Zero W over the usb0 gadget
# link (address resolved WFK_PI_HOST → pinned-MAC arp lookup → 10.0.0.2;
# see pi_discovery.zsh — works in both direct-static and Internet-Sharing
# link modes), verify the OS/kernel/python baseline, then ship the staged
# ARMv6 release binary and run `validate` + `sim` on real hardware.
set -u
SCRIPT_DIR=${0:A:h}
W=$(cd "$SCRIPT_DIR/../.." && pwd)
source "$SCRIPT_DIR/pi_discovery.zsh"
KEY=${WFK_PI_SSH_KEY:-$HOME/.ssh/id_wifikitty_pi}
# zsh does NOT word-split unquoted variables (bash would): a prebuilt
# command string (SSH="ssh … pi@$HOST") would exec as one giant command
# name and fail 127 forever — this is why the 2026-12-31 run reported
# "pi not reachable" while the link was actually up (the wait loop's
# probe never even reached the network). A function + BatchMode probes
# correctly and fails fast instead of prompting.
sshpi() { ssh -o ConnectTimeout=5 -o BatchMode=yes -o StrictHostKeyChecking=accept-new -i "$KEY" "pi@$HOST" "$@"; }

HOST=""
FOUND=""
echo "== waiting for pi (up to 5 min; candidates: WFK_PI_HOST → pinned-MAC arp → 10.0.0.2)…"
for i in $(seq 1 60); do
  for HOST in $(pi_candidates); do
    if sshpi true 2>/dev/null; then echo "pi reachable at $HOST after ~$((i*5))s"; FOUND=$HOST; break; fi
  done
  [ -n "$FOUND" ] && break
  sleep 5
  [ $i -eq 60 ] && { echo "ERROR: pi not reachable"; exit 1; }
done

echo "== device identity:"
sshpi 'uname -a; uname -m; . /etc/os-release && echo "$PRETTY_NAME"; python3 --version 2>&1; ip -br addr show usb0 2>/dev/null || echo "usb0 missing"; ip -br link show usb0 2>/dev/null; systemctl is-active ssh 2>/dev/null; free -m | head -2'

BIN=$W/target/arm-unknown-linux-gnueabihf/release/wifikitty
if [ ! -f "$BIN" ]; then echo "ERROR: ARMv6 release binary missing ($BIN)"; exit 1; fi
echo "== shipping binary ($(du -h "$BIN" | cut -f1)) and running on-device checks:"
scp -q -i "$KEY" -o StrictHostKeyChecking=accept-new -o BatchMode=yes "$BIN" "pi@$HOST:/tmp/wifikitty" || { echo "scp failed"; exit 1; }
sshpi 'chmod +x /tmp/wifikitty && /tmp/wifikitty validate; echo "validate-rc=$?"; /tmp/wifikitty sim; echo "sim-rc=$?"'
echo "== on-device check complete"