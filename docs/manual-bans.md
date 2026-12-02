# Manual fleet-wide bans (#44, slice 1)

Operators ban known-bad IPs across every node in a service group from the controller host. Like `never-ban`, this is a local CLI that writes the controller's SQLite store. There is no HTTP write endpoint.

```sh
# IPs, files (@path) and stdin (@-) mix freely; one entry per line, # comments allowed
fleetguard-controller ban -config server.json -group public-rpc \
  -service public-rpc -transport tcp -ports 443,8899 -ttl 1h -reason "INC-123 RPC flood" \
  203.0.113.7 @attackers.txt

cat ips.txt | fleetguard-controller ban -config server.json -group public-rpc \
  -service public-rpc -ports 443 -reason "INC-123" @-

fleetguard-controller bans  -config server.json -group public-rpc
fleetguard-controller unban -config server.json -group public-rpc -reason "INC-123 over" @attackers.txt
fleetguard-controller unban -config server.json -group public-rpc -reason "INC-123 over" -all
```

## Behaviour

- **Every node in the group** gets the ban, not just the nodes that reported evidence. Cached snapshots for the group are invalidated, so each agent picks up a ban or unban on its next poll.
- **Bans lapse without the controller.** Each decision expires with its snapshot, 90 seconds after signing. The controller re-signs a node's snapshot on the first poll after it is 30 seconds old, until the ban's own TTL (1 minute to 24 hours) ends. If the controller is lost, bans fall off within 90 seconds.
- **Entries are checked one at a time.** A bad entry is rejected with a reason and the rest still apply:
  - `not_an_ip`
  - `ipv6_unsupported`
  - `prefix_unsupported`
  - `range_unsupported`
  - `non_public`: RFC 1918, CGNAT/Tailscale `100.64.0.0/10`, loopback, link-local, multicast, broadcast or unspecified. `-allow-private` admits RFC 1918 for labs only.
  - `controller_address`
  - `protected_source` (signed never-ban list)
  - `group_ban_capacity`
- **The never-ban list wins.** A never-ban update that covers an active ban ends that ban and audits `manual_ban_never_ban_removed`.
- **Banning an active IP again** with the same scope refreshes its TTL. It does not create a duplicate.
- **Every request is audited**: `manual_ban` records the group, scope, TTL, accepted/refreshed/rejected counts, the SHA-256 of the sorted source list, the actor (`uid:N`) and the reason. Unbans are recorded as `manual_unban`.

## Agent prerequisites

Agents still apply their local safety policy to every decision:

- The `-service`, `-transport` and `-ports` values must fall inside the agent's `service_scopes` for the group.
- `max_decision_ttl_seconds` must be at least 120. Decisions carry 90 seconds, and the remainder absorbs clock skew between controller and agent.
- `max_offline_age_seconds` must exceed 30 seconds plus `poll_interval_seconds` (the examples use 90 and 5). Otherwise the agent treats its last accepted snapshot as offline and drops bans between re-signs.
- `max_decisions` caps how many bans one agent accepts.

If the snapshot violates any of these, the agent rejects the **whole snapshot**. It keeps its previous snapshot until that one expires and acks `rejected` with `scope_mismatch`. Check it with `fleetguardctl status`. The agent also withholds a never-ban entry on its own, one at a time, while the rest of the snapshot still applies.

## Limits in this slice

- Single IPv4 hosts only. Prefixes, ranges and `hash:net` sets are the next slice.
- At most 256 active bans per group (`protocol.MaxDecisions`). Raising this for 5,000+ entries depends on the firewalld write-rate spike.
- No Grafana panels yet. They come with the bulk slice.
