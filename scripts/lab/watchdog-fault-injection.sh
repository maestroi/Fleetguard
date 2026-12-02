#!/usr/bin/env bash
# #47 lab acceptance: run ONLY on a disposable lab VM with console access.
# Prereqs: agent installed with deploy/systemd/fleetguard-agent*.service in
# enforce mode, a controller publishing a still-valid ban on $LAB_SOURCE (TTL
# well past the ~10 min run), and the ipset the agent owns in $FG_IPSET.
# Touches no non-Fleetguard objects.
#
# Pass criteria per fault (journal read after a cursor taken just before it):
#   sigkill            cleanup ran, agent restarted, ban re-applied
#   sigstop-agent      watchdog timeout, cleanup ran, ban re-applied
#   sigstop-firewalld  watchdog timeout while firewalld is frozen (cleanup
#                      cannot work then: documented limitation); after resume
#                      the ban is re-applied
# and never the emergency latch: single faults must not trip OnFailure.
set -euo pipefail
[[ -f /etc/fleetguard/DISPOSABLE_LAB_VM ]] || { echo "refusing: not a marked disposable lab VM" >&2; exit 2; }
: "${LAB_SOURCE:?set LAB_SOURCE (banned test IP)}" "${FG_IPSET:?set FG_IPSET (Fleetguard-owned ipset)}"
latch=/var/lib/fleetguard/emergency-disabled
watchdog_deadline=$((60 + 30 + 15))

has_entry() { firewall-cmd --ipset="$FG_IPSET" --get-entries 2>/dev/null | grep -Fqx "$LAB_SOURCE"; }
wait_entry() { for _ in $(seq "$1"); do has_entry && return 0; sleep 1; done; return 1; }
cursor() { journalctl -u fleetguard-agent -n0 --show-cursor --no-pager | sed -n 's/^-- cursor: //p'; }
logged() { journalctl -u fleetguard-agent --after-cursor="$1" --no-pager -o cat | grep -q "$2"; }
wait_log() { for _ in $(seq "$3"); do logged "$1" "$2" && return 0; sleep 1; done; return 1; }
fw_pid() { systemctl show -p MainPID --value firewalld; }
result() { printf '%-20s %s\n' "$1" "$2"; }
trap 'kill -CONT "$(fw_pid)" 2>/dev/null || true' EXIT

[[ -e $latch ]] && { echo "refusing: emergency latch already set ($latch)" >&2; exit 2; }
for fault in sigkill sigstop-agent sigstop-firewalld; do
  systemctl restart fleetguard-agent
  if ! wait_entry 60; then result "$fault" "SETUP FAIL (ban not installed)"; continue; fi
  sleep 2
  c=$(cursor); pid=$(systemctl show -p MainPID --value fleetguard-agent); t0=$SECONDS
  verdict=PASS
  case $fault in
    sigkill)
      kill -KILL "$pid"
      wait_log "$c" "owned runtime firewall entries removed" 15 || verdict="FAIL (no cleanup)"
      ;;
    sigstop-agent)
      kill -STOP "$pid"
      wait_log "$c" "Watchdog timeout" "$watchdog_deadline" || verdict="FAIL (no watchdog kill)"
      [[ $verdict == PASS ]] && { wait_log "$c" "owned runtime firewall entries removed" 45 || verdict="FAIL (no cleanup after watchdog)"; }
      ;;
    sigstop-firewalld)
      kill -STOP "$(fw_pid)"
      wait_log "$c" "Watchdog timeout" "$watchdog_deadline" || verdict="FAIL (no watchdog kill)"
      kill -CONT "$(fw_pid)"
      ;;
  esac
  if [[ $verdict == PASS ]] && ! wait_entry 60; then verdict="FAIL (ban not re-applied)"; fi
  [[ -e $latch ]] && verdict="FAIL (emergency latch set by a single fault)"
  result "$fault" "$verdict after $((SECONDS - t0))s"
  [[ -e $latch ]] && break
done
