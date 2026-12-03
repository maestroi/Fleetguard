# Manual fleet-wide bans (#44)

Operators ban known-bad IPs and prefixes across every node in a service group from the controller host, up to 9,999 active bans per group. Like `never-ban`, this is a local CLI that writes the controller's SQLite store. There is no HTTP write endpoint.

```sh
# IPs, files (@path) and stdin (@-) mix freely; one entry per line, # comments allowed
fleetguard-controller ban -config server.json -group public-rpc \
  -service public-rpc -transport tcp -ports 443,8899 -ttl 1h -reason "INC-123 RPC flood" \
  203.0.113.7 @attackers.txt

# prefixes (/16-/31) need -allow-prefix, and agents on the nftables backend
fleetguard-controller ban -config server.json -group public-rpc \
  -service public-rpc -ports 443 -allow-prefix -reason "INC-124 scanner range" 198.51.100.0/24

cat ips.txt | fleetguard-controller ban -config server.json -group public-rpc \
  -service public-rpc -ports 443 -reason "INC-123" @-

fleetguard-controller bans  -config server.json -group public-rpc
fleetguard-controller unban -config server.json -group public-rpc -reason "INC-123 over" @attackers.txt
fleetguard-controller unban -config server.json -group public-rpc -reason "INC-123 over" -all
```

## Behaviour

- **Every node in the group** gets the ban, not just the nodes that reported evidence. Cached snapshots for the group are invalidated, so each agent picks up a ban or unban on its next poll.
- **Bulk lists travel as sets.** The controller signs all bans that share a scope into one compact set, so 5,000 bans add about 90 KB to a snapshot. Agents expand each set back into single entries before any check.
- **Bans lapse without the controller.** Each decision expires with its snapshot, 90 seconds after signing. The controller re-signs a node's snapshot on the first poll after it is 30 seconds old, until the ban's own TTL (1 minute to 24 hours) ends. If the controller is lost, bans fall off within 90 seconds.
- **Entries are checked one at a time.** A bad entry is rejected with a reason and the rest still apply:
  - `not_an_ip`
  - `ipv6_unsupported`
  - `prefix_unsupported` (prefix without `-allow-prefix`)
  - `prefix_too_broad` (wider than /16)
  - `prefix_not_canonical` (host bits set, such as `203.0.113.7/24`)
  - `range_unsupported`
  - `non_public`: overlaps RFC 1918, CGNAT/Tailscale `100.64.0.0/10`, `0.0.0.0/8`, loopback, link-local, multicast or reserved `240.0.0.0/4`. `-allow-private` admits RFC 1918 for labs only.
  - `controller_address` (the source or prefix contains it)
  - `protected_source` (signed never-ban list)
  - `group_ban_capacity` (9,999 active bans per group)
  - `group_scope_capacity` (64 distinct service/transport/ports scopes per group)
- **The never-ban list wins.** A never-ban update that covers an active ban ends that ban and audits `manual_ban_never_ban_removed`.
- **Banning an active IP again** with the same scope refreshes its TTL. It does not create a duplicate.
- **Unban takes any entry that could have been banned**, whatever `-allow-private` or `-allow-prefix` say.
- **A ban ending inside a snapshot** is rounded down to a 30-second boundary, so it is never enforced past its TTL.
- **Every request is audited**: `manual_ban` records the group, scope, TTL, accepted/refreshed/rejected counts, the SHA-256 of the sorted source list, the actor (`uid:N`) and the reason. Unbans are recorded as `manual_unban`.

## Agent prerequisites

Agents still apply their local safety policy to every entry:

- The `-service`, `-transport` and `-ports` values must fall inside the agent's `service_scopes` for the group.
- `max_decision_ttl_seconds` must be at least 120. Decisions carry 90 seconds, and the remainder absorbs clock skew between controller and agent.
- `max_offline_age_seconds` must exceed 30 seconds plus `poll_interval_seconds` (the examples use 90 and 5). Otherwise the agent treats its last accepted snapshot as offline and drops bans between re-signs.
- `max_decisions` (1 to 10,000) caps how many entries one agent accepts. Raise it for bulk lists.

**Entries are withheld one at a time** when they overlap a local protection (`protected_cidrs`, `controller_ips`, management interface networks, reserved ranges) or the fleet never-ban list, and when a prefix reaches the firewalld backend. The rest of the list still applies and the agent acks `partially_applied`. A scope, TTL or cap violation still rejects the **whole snapshot** (`scope_mismatch`, see `fleetguardctl status`), because it means the controller and the agent disagree on configuration.

### Agent backend

Bulk bans need `"firewall_backend": "nftables"` (no `zone` or `bindings`). The agent then owns exactly one table, `inet fleetguard`, with one interval set and one `ip saddr @set <proto> dport <port> drop` rule per port, in an input chain at priority `filter - 10`. Every change replaces the table in one atomic `nft -f` transaction, and only when the kernel readback differs. The agent never touches another table. firewalld leaves this table alone on reload and restart, and `cleanup-owned` (ExecStopPost) deletes it. Like the firewalld backend, it needs the disposable-VM `lab_confirm` and `host_input_verified` attestation, and it covers host INPUT only, not Docker FORWARD.

The firewalld backend keeps working for small lists of hosts. It writes one D-Bus call per entry (5,000 entries take about 90 s, past the 15 s reconcile timeout), and its `hash:ip` sets cannot hold prefixes.

## Metrics

| Metric | Meaning |
|---|---|
| `fleetguard_controller_manual_bans_active{group}` | Active operator bans per group |
| `fleetguard_controller_manual_ban_entries_rejected_total{reason}` | Ban CLI entries rejected, by the reasons above |
| `fleetguard_agent_entries_rejected_total{reason}` | Entries an agent withheld at acceptance: `local_protected`, `unsupported_source` |
| `fleetguard_agent_withheld_decisions{reason}` | Entries withheld on the last reconcile |
| `fleetguard_agent_policy_apply_lag_seconds` | Controller signing to the agent's first successful reconcile of that revision. Needs NTP on both hosts; a negative value is clock skew |

The Grafana dashboard has a "Manual fleet bans (#44)" row with these.

## Lab result (2026-12-03)

The four-VM lab (Ubuntu 24.04, nftables 1.0.9, two agents on the nftables backend, 5 s poll) ran:

- a 5,005-entry list file: the generator, 5,000 public IPs, a /16, plus the controller address, loopback and a non-canonical prefix (all three rejected per entry);
- 5,002 entries stored in 1.06 s;
- port 22 dropped from the generator on both agents 1.3 s and 2.4 s after the ban committed. That is clock-skew corrected; the VMs have no NTP, about 1 s apart. Signing to kernel apply was about 0.1 s;
- the unrelated port 9464 and the controller's own SSH still reachable;
- the agent at 11–14 MB memory;
- an agent-only protected IP in a later list withheld on both agents, the rest applied, acks `partially_applied`;
- the table surviving `firewall-cmd --reload` and a firewalld restart, deleted on agent stop and re-applied on start;
- unban of the same list file: port 22 reachable again on both agents within 3.5 s, and the table deleted;
- with the controller stopped, every ban lapsing within 100 s.

## Limits

- IPv4 only. Ranges (`a-b`) are rejected; split them into prefixes.
- Grafana panels were checked against live metric scrapes, not rendered in the lab Grafana.
- Convergence at 1,000 agents is not measured yet (#16).
