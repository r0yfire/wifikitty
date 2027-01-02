#!/bin/zsh
# verify_bootfs.sh — byte-level gate for the Pi boot partition.
#
# READ-ONLY: verifies boot-critical state against the repo's golden
# sources (userdata.yaml + required cmdline/config tokens). Exit 0 only
# when every check passes (BOOTFS-OK). Any write to the card must go
# through fix_bootfs.sh (single writer), and every card handoff must
# pass this gate — added 2026-12-31 after four gadget-enumeration
# incidents where "the config looks right" was unverifiable claim.
#
# Usage: zsh tools/pi/verify_bootfs.sh [bootfs-dir]
# Env:   WFK_PI_BOOTFS (default /Volumes/bootfs)
set -u
SCRIPT_DIR=${0:A:h}
B=${1:-${WFK_PI_BOOTFS:-/Volumes/bootfs}}
WFK_GADGET_DEV_MAC=${WFK_GADGET_DEV_MAC:-02:00:00:00:00:02}
WFK_GADGET_HOST_MAC=${WFK_GADGET_HOST_MAC:-02:00:00:00:00:01}
fails=0
ok()  { echo "[OK]   $1"; }
bad() { echo "[FAIL] $1"; fails=$((fails+1)); }
note(){ echo "[note] $1"; }

if [ ! -d "$B" ]; then
  echo "ERROR: no bootfs at $B (mount the card first: diskutil mount disk2s1)"
  exit 2
fi

# 1) cmdline.txt — single line, LF-terminated, no CR, required tokens.
CMD="$B/cmdline.txt"
if [ ! -f "$CMD" ]; then
  bad "cmdline.txt missing"
else
  lines=$(wc -l < "$CMD" | tr -d ' ')
  if [ "$lines" -le 1 ]; then ok "cmdline.txt: single line"; else bad "cmdline.txt: $lines lines (must be 1)"; fi
  if grep -q "$(printf '\r')" "$CMD"; then bad "cmdline.txt: contains CR"; else ok "cmdline.txt: no CR"; fi
  if [ "$(tail -c 1 "$CMD" | xxd -p)" = "0a" ]; then ok "cmdline.txt: LF-terminated"; else bad "cmdline.txt: not LF-terminated"; fi
  for tok in "console=serial0,115200" "root=PARTUUID=" "rootfstype=ext4" "rootwait" \
             "modules-load=dwc2,g_ether" \
             "g_ether.dev_addr=$WFK_GADGET_DEV_MAC" "g_ether.host_addr=$WFK_GADGET_HOST_MAC"; do
    if grep -q -- "$tok" "$CMD"; then ok "cmdline.txt: has $tok"; else bad "cmdline.txt: MISSING $tok"; fi
  done
fi

# 2) config.txt — exactly one active dwc2 peripheral, no active host mode,
#    E-ink enablement present exactly once each.
CFG="$B/config.txt"
if [ ! -f "$CFG" ]; then
  bad "config.txt missing"
else
  n=$(grep -c '^dtoverlay=dwc2,dr_mode=peripheral' "$CFG")
  if [ "$n" = 1 ]; then ok "config.txt: exactly one active dr_mode=peripheral"; else bad "config.txt: $n active dr_mode=peripheral lines (want 1)"; fi
  n=$(grep -c '^dtoverlay=dwc2,dr_mode=host' "$CFG")
  if [ "$n" = 0 ]; then ok "config.txt: no active dr_mode=host"; else bad "config.txt: $n active dr_mode=host lines (want 0)"; fi
  for tok in '^dtparam=spi=on' '^dtparam=i2c_arm=on'; do
    n=$(grep -c "$tok" "$CFG")
    if [ "$n" = 1 ]; then ok "config.txt: $tok present once"; else bad "config.txt: $tok count=$n (want 1)"; fi
  done
  others=$(grep -E '^dtoverlay=' "$CFG" | grep -v 'dwc2' || true)
  [ -n "$others" ] && note "config.txt: other active overlays: $(echo "$others" | tr '\n' ' ')"
fi

# 3) user-data — byte-identical to the repo's golden userdata.yaml.
if [ ! -f "$B/user-data" ]; then
  bad "user-data missing"
else
  a=$(shasum -a 256 "$B/user-data" | awk '{print $1}')
  b=$(shasum -a 256 "$SCRIPT_DIR/userdata.yaml" | awk '{print $1}')
  if [ "$a" = "$b" ]; then ok "user-data: sha256 matches repo userdata.yaml ($a)"; else bad "user-data: sha256 MISMATCH (card=$a repo=$b)"; fi
fi

# 3b) provenance — reject post-write drift of boot-critical files. The
#     record is written by fix_bootfs.sh (single writer); added 2027-01-02
#     after a hand-edited cmdline.txt (old card's root=PARTUUID substituted
#     for the image's, `resize` token dropped, zero FAT timestamp) slipped
#     past the token-prefix gate and would have kernel-panicked the next
#     boot. Absent record = card predates the guard: note, not fail.
PROV="$B/WIKIFITY-PROVENANCE"
if [ ! -f "$PROV" ]; then
  note "WIKIFITY-PROVENANCE: absent (card predates the guard — run fix_bootfs.sh to record it)"
else
  n=0
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    case "$line" in \#*) continue ;; esac
    h=${line%% *}
    p=${line##* }
    base=${p:t}
    n=$((n+1))
    if [ ! -f "$B/$base" ]; then
      bad "provenance: recorded file $base missing"
    else
      a=$(shasum -a 256 "$B/$base" | awk '{print $1}')
      if [ "$a" = "$h" ]; then ok "provenance: $base intact ($h)"; else bad "provenance: $base DRIFTED since fix_bootfs wrote it (recorded=$h now=$a) — re-run fix_bootfs.sh (single writer)"; fi
    fi
  done < "$PROV"
  if [ "$n" -ge 3 ]; then ok "provenance: $n files verified against the writer's record"; else bad "provenance: only $n entries recorded (want >=3)"; fi
fi

# 4) meta-data — present with the local datasource.
if [ -f "$B/meta-data" ] && grep -q 'instance_id' "$B/meta-data"; then
  ok "meta-data: present (instance_id set)"
else
  bad "meta-data: missing or without instance_id"
fi

# 5) ssh enable file — informational: required on a fresh flash, consumed
#    by Raspberry Pi OS first boot afterwards.
if [ -f "$B/ssh" ]; then ok "ssh: present (fresh-flash state)"; else note "ssh: absent (consumed by first boot — expected on a used card)"; fi

# 6) provisioning stamp — informational (written by the device on first boot).
if [ -f "$B/WIKIFITY-PROVISIONED" ]; then note "WIKIFITY-PROVISIONED stamp present (device completed provisioning at least once)"; else note "no WIKIFITY-PROVISIONED stamp (fresh card, or provisioning never completed)"; fi

echo "---"
if [ "$fails" = 0 ]; then
  echo "BOOTFS-OK: $B passes all boot-critical checks"
  exit 0
else
  echo "BOOTFS-BAD: $fails check(s) failed — re-run fix_bootfs.sh (single writer) before booting the Pi"
  exit 1
fi