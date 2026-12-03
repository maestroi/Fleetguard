# Performance results

Only measured numbers with hardware and command. No extrapolation to fleet
scale. Targets (not achieved) are listed separately.

## Targets (from mission; unverified)
≥1,000 polling agents; fleet-ban convergence P95 ≤5s, P99 ≤10s; 5,000-entry
bulk operations; 10,000 active decisions per group; idle agent RSS <30 MB and
CPU <1% of a core; bounded resources under overload; zero lockouts.

## Measurements

| Date | What | Result | Command | Hardware |
|---|---|---|---|---|
| 2026-11-28 | `ProtectionIndex.Overlaps`, 4,096 /24 protections, miss | ~45–51 ns/op | `go test -run '^$' -bench ProtectionIndex ./pkg/protocol` | dev workstation, 32 logical CPUs, Go 1.27.0, linux/amd64 (shared, not isolated) |
| 2026-12-02 | firewalld runtime ipset `addEntry` over D-Bus (agent's client), `hash:net`, one call per entry | 1k: 5.6 s (179/s); 5k: 1 m 30 s (55/s); 20k: 21 m 46 s (15/s) | `sudo ./fwspike` (`scripts/lab/fwspike`) | lab VM `fg-agent-a` on pve05, Ubuntu 24.04.2, firewalld 2.1.1, kernel 6.8.0-60 |
| 2026-12-02 | firewalld runtime ipset `removeEntry`, same set | 1k: 2.2 s (454/s); 5k: 30 s (168/s); 20k: 7 m 55 s (42/s) | same | same |
| 2026-12-02 | nftables atomic set replace (`nft -f`, `flags interval, timeout`), first / repeat | 1k: 10 / 15 ms; 5k: 33 / 37 ms; 20k: 117 / 126 ms | same | same |
| 2026-12-03 | #44 bulk ban end to end: 5,002 entries (5,001 /32 + one /16) on port 22, nftables backend, 2 agents, 5 s poll | CLI store 1.06 s; ban commit to TCP drop from the generator 1.3 s (agent a) and 2.4 s (agent b); signing to kernel apply about 0.1 s; unban to reachable 3.5 s on both; agent memory 11–14 MB | `fleetguard-controller ban ... @list` with a 0.1 s TCP probe loop on `fg-generator`; times corrected for about 1 s clock skew (no NTP on the lab bridge) | lab VMs `fg-control`, `fg-agent-a/b`, `fg-generator` on pve05, Ubuntu 24.04.2, nftables 1.0.9 |
| 2026-12-03 | `AddManualBans` with 5,002 sources, unit test | about 1.1 s | `go test -run TestBulkBansSignAsOneSet -v ./internal/controller/store` | dev workstation, 32 logical CPUs, Go 1.27.0 |
| 2026-12-02 | Fleetguard-owned `inet` table across `firewall-cmd --reload` and `systemctl restart firewalld` | 20,000 entries before, after reload, after restart (untouched) | same | same |

Existing CI benchmarks (`BenchmarkReconcile`, `BenchmarkCardinalityCapped`)
run with tiny `-benchtime` as smoke checks; their numbers are not recorded as
results.

**Bulk-ban backend decision (#44):** firewalld's per-entry runtime ipset writes slow down as the set grows: the per-entry rate falls from 179/s to 15/s between 1k and 20k entries. A 5,000-IP ban would take about 90 s per port set, far over the 5–10 s convergence target. Firewalld 2.x has no runtime bulk method. An atomic nft replace of the same 5,000 entries takes about 35 ms, and firewalld leaves a separate table alone on reload and restart. Slice 2 therefore uses a Fleetguard-owned nftables table. Not yet re-measured on 26.04 (firewalld 2.3.1).

## Not yet measured
Everything in #16: multi-agent controller load, SQLite contention, signature
cost at fleet scale, convergence latency, firewalld reconcile at
1/100/1k/5k/10k entries.
