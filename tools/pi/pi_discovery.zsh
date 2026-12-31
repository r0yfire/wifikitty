# Shared helpers for resolving the Pi's address over the gadget link.
# Sourced by device_check.sh / set_link_mode.sh (zsh).
#
# The gadget MAC is pinned by fix_bootfs.sh (kernel cmdline params,
# default 02:00:00:00:00:02), so the device is discoverable in BOTH
# link modes — direct static (10.0.0.x) and macOS Internet Sharing
# DHCP — by looking its MAC up in the host arp table.
WFK_PI_MAC_DEFAULT=02:00:00:00:00:02
WFK_PI_HOST_FALLBACK=10.0.0.2

# Normalize a MAC to lowercase unseparated hex. macOS arp prints
# compressed octets (02:0:0:0:0:2), so compare octet-wise, not text-wise.
normmac() {
  local IFS=':' parts out="" o
  parts=(${=1})
  [ ${#parts[@]} -eq 6 ] || return 1
  for o in $parts; do
    out+=$(printf '%02x' "0x$o" 2>/dev/null) || return 1
  done
  print -r -- "$out"
}

# Print every IPv4 the host arp table currently associates with the Pi's
# pinned MAC (one per line). macOS keeps STALE entries after the device
# moves (e.g. a static 10.0.0.2 entry surviving a DHCP re-lease), so
# callers try each candidate instead of trusting the first match.
discover_pi_ips() {
  local want line ip mac found=0
  want=$(normmac "${WFK_PI_MAC:-$WFK_PI_MAC_DEFAULT}") || return 1
  while IFS= read -r line; do
    ip=$(print -r -- "$line" | grep -oE '\(([0-9]{1,3}\.){3}[0-9]{1,3}\)' | tr -d '()' | head -1)
    [ -n "$ip" ] || continue
    mac=$(print -r -- "$line" | grep -oE '([0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}' | head -1)
    [ -n "$mac" ] || continue
    mac=$(normmac "$mac") || continue
    if [ "$mac" = "$want" ]; then print -r -- "$ip"; found=1; fi
  done < <(arp -an 2>/dev/null)
  [ "$found" = 1 ]
}

# Probe order: WFK_PI_HOST override, every arp-table match for the pinned
# MAC (stale entries included — dead ones fail the ssh probe fast), then
# the static default. One candidate per line.
pi_candidates() {
  local seen=" " ip
  if [ -n "${WFK_PI_HOST:-}" ]; then print -r -- "$WFK_PI_HOST"; seen+="$WFK_PI_HOST "; fi
  for ip in $(discover_pi_ips 2>/dev/null); do
    case "$seen" in *" $ip "*) ;; *) seen+="$ip "; print -r -- "$ip" ;; esac
  done
  print -r -- "$WFK_PI_HOST_FALLBACK"
}

# First candidate (single-shot convenience; e.g. the pre-switch target).
resolve_pi_host() { pi_candidates | head -1; }
