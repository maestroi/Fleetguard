# Agent watchdog and independent TTL recovery (#47)

Runtime firewalld IP-set entries are removed only by reconciliation, so
expiry depends on a live, *working* agent. This document says what covers
each failure and what does not.

| Failure | Mechanism | Bans removed by | Verified |
|---|---|---|---|
| Controller down / partition | snapshot lease + `max_offline_age` (≤300 s) | agent reconcile | rootless unit |
| Clean stop | agent `RemoveOwned` on exit, then `ExecStopPost` | agent, then cleanup command | rootless unit (cleanup no-op path) |
| Crash / SIGKILL | `ExecStopPost` cleanup, restart re-applies still-valid signed state | `fleetguardctl cleanup-owned` | lab 2026-12-02 (re-applied after 2 s) |
| Blocked D-Bus call | 15 s `ReconcileTimeout` on every backend call (godbus honours context cancellation) | next reconcile; watchdog if it persists | rootless unit (`TestReconcileTimeoutBoundsHungBackend`) |
| Hang / deadlock / SIGSTOP | `WatchdogSec=60`; `WATCHDOG=1` only after a **successful** reconcile → SIGABRT, SIGKILL after `TimeoutStopSec` | `ExecStopPost` cleanup | rootless unit (ping logic); lab 2026-12-02 (agent SIGSTOP: killed at ~60 s) |
| Reconcile failing repeatedly | no pings → watchdog kill → restart | `ExecStopPost` cleanup | rootless unit |
| Crash loop | `StartLimitBurst=5` / 120 s → `OnFailure` emergency latch, gated by `ExecCondition` so single crashes do not latch | emergency-disable D-Bus cleanup | lab 2026-12-02 |
| firewalld wedged entirely | watchdog kills the agent (no successful reconcile); cleanup times out until firewalld resumes | **not covered** while wedged; documented limitation | lab 2026-12-02 (firewalld SIGSTOP: killed at ~60 s, ban re-applied after resume) |
| Clock jump | leases use wall-clock expiry; restored state rejects acceptance timestamps in the future | – | existing unit tests |

**Trade-off.** Because cleanup runs after *every* stop, a SIGKILL'd agent's
still-valid bans disappear for roughly `RestartSec` plus startup time (about
1–2 s) before the restarted agent re-applies them. Failing open briefly is
preferred over leaving unbounded stale bans.

**Configuration constraint.** The agent refuses to start when
`WatchdogSec < 3 × reconcile_interval_seconds + 15 s`, so transient slowness
cannot trigger kills. Watchdog health is exported as
`fleetguard_agent_watchdog_enabled` and
`fleetguard_agent_watchdog_last_ping_timestamp_seconds`.

**systemd compatibility.** Uses `Type=notify`, `NotifyAccess=main`,
`WatchdogSec`, `ExecStopPost`, `OnFailure` and `StartLimit*`, all available
since systemd 209 (EL8 ships 239). `OnFailure` also fires on single crashes
that systemd then restarts. On systemd 255 (Ubuntu 24.04) it did so even with
`RestartMode=direct`, latching emergency disable on the first SIGKILL. The
emergency unit therefore has an `ExecCondition` that latches only when the
agent is still `failed` 5 seconds later, after systemd has stopped restarting it. `ExecCondition` needs systemd 243 or
later; older versions latch on the first crash (fail-safe). sd_notify is
implemented with the standard library; there is no libsystemd dependency.

## Kernel-enforced expiry: investigated, not usable through firewalld

firewalld supports a set-level `timeout` option. Per
`src/firewall/core/fw_ipset.py` (main branch, read 2026-11-28), `add_entry` on
a timeout set passes the entry to the kernel but does **not** record it. As a
result:
- `getEntries` cannot read it back;
- `removeEntry` raises NOT_ENABLED, so an operator unban cannot remove it before expiry;
- duplicate and overlap checks are skipped.

That breaks readback-verified enforcement and fast unban. Writing to the
kernel set directly with nft would bypass firewalld ownership, which this
project forbids. Lab confirmation on the target firewalld versions is still
outstanding.

**Conclusion:** expiry is not *guaranteed* independent of the host. It is
guaranteed only while systemd and firewalld themselves work. Enforcement must
not be called production-ready on the basis of this mechanism alone (gate G5
stays open until the lab run below passes).

## Lab acceptance (disposable VM only)

`scripts/lab/watchdog-fault-injection.sh` needs a still-valid ban installed.
For each fault it takes a journal cursor and then injects the fault:

| Fault | Pass condition |
|---|---|
| SIGKILL | `ExecStopPost` cleanup and the ban re-applied by the restarted agent |
| Agent SIGSTOP | watchdog timeout, then cleanup and re-apply |
| firewalld SIGSTOP | watchdog timeout while firewalld is frozen, then re-apply after it resumes |

Every fault fails if the emergency latch appears. The script refuses to run
without the lab marker file or with the latch already set, and it never touches
non-Fleetguard objects.

**Result, 2026-12-02** (pve05 `fg-agent-a`, Ubuntu 24.04.2, systemd 255.4,
firewalld 2.1.1):

| Case | Result |
|---|---|
| SIGKILL | pass in 2 s |
| Agent SIGSTOP | pass in about 60 s (watchdog kill) |
| firewalld SIGSTOP | pass in about 60 s |
| Crash loop (7 SIGKILLs at 3 s intervals) | latch set; only Fleetguard drops removed |
| Single SIGKILL | no latch |

The first run found that `OnFailure` latched emergency-disable on a single
SIGKILL despite `RestartMode=direct`, hence the `ExecCondition`. It also showed
that the earlier version of the script could pass on a cleanup line left by its
own setup restart.
