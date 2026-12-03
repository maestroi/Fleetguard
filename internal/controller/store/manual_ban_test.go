//go:build linux && cgo

package store

import (
	"crypto/ed25519"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/maestroi/Fleetguard/pkg/protocol"
)

func TestManualBansReachEveryNodeAndLapseWithTheSnapshot(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "private", "c.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	public, key, _ := ed25519.GenerateKey(nil)
	fleetPub, fleetKey, _ := ed25519.GenerateKey(nil)
	keys := map[string]ed25519.PublicKey{"fleet": fleetPub}
	trusted := map[string]ed25519.PublicKey{"k": public}
	now := time.Now().UTC()
	const group = "rpc"
	scope := BanScope{Service: "rpc", Transport: "tcp", Ports: []uint16{443, 8899}}
	ips := func(s ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, v := range s {
			out = append(out, netip.MustParsePrefix(v))
		}
		return out
	}
	decisions := func(node string, at time.Time) []protocol.Decision {
		t.Helper()
		wire, _, err := db.Snapshot(node, group, "k", key, at)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := protocol.VerifySignedSnapshot(wire, trusted, protocol.Audience{NodeID: node, ServiceGroup: group}, 0, at)
		if err != nil {
			t.Fatal(err)
		}
		return snap.Decisions
	}

	// A node with a cached empty snapshot must see the ban on its next poll.
	if got := decisions("node-a", now); len(got) != 0 {
		t.Fatalf("unexpected decisions %v", got)
	}
	if _, err := db.UpdateNeverBan([]protocol.Protection{{CIDR: "198.51.100.0/24", Category: protocol.ProtectionPeers}}, false, "uid:1", "peer", "fleet", fleetKey, now, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	res, err := db.AddManualBans(group, scope, ips("203.0.113.7/32", "198.51.100.9/32", "203.0.113.8/32"), time.Hour, "uid:1", "INC-1", keys, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Accepted) != 2 || res.Rejected["198.51.100.9/32"] != string(protocol.ReasonProtectedSource) {
		t.Fatalf("never-ban entry must be rejected alone: %+v", res)
	}
	for _, node := range []string{"node-a", "node-b"} {
		got := decisions(node, now)
		if len(got) != 2 || got[0].Source != "203.0.113.7/32" || got[0].ReasonCode != ManualBanReason || len(got[0].DestinationPorts) != 2 {
			t.Fatalf("%s: %+v", node, got)
		}
		if got[0].ExpiresAt.After(now.Add(SnapshotLifetime)) {
			t.Fatal("decision outlives its snapshot; a lost controller would not lapse bans")
		}
	}

	// Re-banning refreshes, it does not duplicate.
	if res, _ = db.AddManualBans(group, scope, ips("203.0.113.7/32"), 2*time.Hour, "uid:1", "INC-1", keys, now); len(res.Refreshed) != 1 {
		t.Fatalf("expected refresh: %+v", res)
	}
	// The refresh extends the ban and leaves the others alone; at the
	// original TTL only the refreshed ban is still active.
	if bans, _ := db.ManualBans(group, now.Add(90*time.Minute)); len(bans) != 1 || bans[0].Source != "203.0.113.7/32" {
		t.Fatalf("refresh did not extend the ban: %+v", bans)
	}

	// A lab approval keeps the manual bans in the node's snapshot.
	lab := protocol.Decision{ID: "lab-1", Source: "172.29.50.13/32", Action: protocol.ActionDrop, Service: "rpc", Transport: "tcp", DestinationPorts: []uint16{8899}, ExpiresAt: now.Add(time.Minute), ReasonCode: "verified_multi_node_abuse"}
	if err := db.PublishApprovedDecision(group, []string{"node-a", "node-b"}, lab, "k", key, keys, now); err != nil {
		t.Fatal(err)
	}
	if got := decisions("node-a", now); len(got) != 3 {
		t.Fatalf("lab approval dropped manual bans: %+v", got)
	}

	// Unban reaches every node on its next poll.
	// An empty source list must never widen to "remove everything".
	if _, err := db.RemoveManualBans(group, nil, false, "uid:1", "typo", now); err == nil {
		t.Fatal("empty unban accepted")
	}
	if _, err := db.RemoveManualBans(group, ips("203.0.113.8/32"), true, "uid:1", "both", now); err == nil {
		t.Fatal("sources plus all accepted")
	}
	removed, err := db.RemoveManualBans(group, ips("203.0.113.8/32"), false, "uid:1", "done", now)
	if err != nil || len(removed) != 1 {
		t.Fatal(removed, err)
	}
	if got := decisions("node-b", now); len(got) != 1 || got[0].Source != "203.0.113.7/32" {
		t.Fatalf("unban not applied: %+v", got)
	}

	// A new never-ban entry ends a ban it covers.
	if _, err := db.UpdateNeverBan([]protocol.Protection{{CIDR: "203.0.113.7/32", Category: protocol.ProtectionPartners}}, false, "uid:1", "partner", "fleet", fleetKey, now, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := decisions("node-a", now); len(got) != 0 {
		t.Fatalf("never-ban did not end the ban: %+v", got)
	}
}

func TestManualBanCapacityRejectsPerEntry(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "private", "c.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	var sources []netip.Prefix
	for i := 0; i < MaxGroupBans+3; i++ {
		sources = append(sources, netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 32))
	}
	res, err := db.AddManualBans("g", BanScope{Service: "s", Transport: "tcp", Ports: []uint16{22}}, sources, time.Hour, "uid:1", "flood", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Accepted) != MaxGroupBans || len(res.Rejected) != 3 {
		t.Fatalf("accepted=%d rejected=%d", len(res.Accepted), len(res.Rejected))
	}
	if _, err := db.AddManualBans("g", BanScope{Service: "s", Transport: "tcp", Ports: []uint16{22}}, sources[:1], 48*time.Hour, "uid:1", "x", nil, now); err == nil {
		t.Fatal("accepted a TTL over 24h")
	}
}

// Agents drop state max_offline_age after their last acceptance (90 s in every
// example config) and reject decisions over max_decision_ttl (>= 120 s). A
// snapshot served unchanged for 2 minutes, with decisions expiring exactly
// 120 s after signing, broke both on the lab VMs.
func TestSnapshotsAreResignedBeforeAgentsGoStale(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "private", "c.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	public, key, _ := ed25519.GenerateKey(nil)
	trusted := map[string]ed25519.PublicKey{"k": public}
	now := time.Now().UTC()
	snap := func(at time.Time) (uint64, []protocol.Decision) {
		t.Helper()
		wire, rev, err := db.Snapshot("node-a", "rpc", "k", key, at)
		if err != nil {
			t.Fatal(err)
		}
		got, err := protocol.VerifySignedSnapshot(wire, trusted, protocol.Audience{NodeID: "node-a", ServiceGroup: "rpc"}, 0, at)
		if err != nil {
			t.Fatal(err)
		}
		return rev, got.Decisions
	}
	if _, err := db.AddManualBans("rpc", BanScope{Service: "rpc", Transport: "tcp", Ports: []uint16{443}}, []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}, time.Hour, "uid:1", "x", nil, now); err != nil {
		t.Fatal(err)
	}
	first, d := snap(now)
	if len(d) != 1 || d[0].ExpiresAt.Sub(now) > 100*time.Second {
		t.Fatalf("decision TTL leaves no skew margin under a 120 s agent cap: %+v", d)
	}
	if rev, _ := snap(now.Add(10 * time.Second)); rev != first {
		t.Fatal("re-signed before the refresh age")
	}
	// Every refresh is a new acceptance; with 5 s polls the agent's last
	// acceptance is never older than refresh + poll, well under 90 s.
	at := now
	for i := 0; i < 8; i++ {
		at = at.Add(SnapshotRefresh + 5*time.Second)
		rev, d := snap(at)
		if rev <= first || len(d) != 1 || !d[0].ExpiresAt.After(at.Add(60*time.Second)) {
			t.Fatalf("poll %d at +%s: rev=%d decisions=%+v", i, at.Sub(now), rev, d)
		}
		first = rev
	}

	// A lab approval is served until it expires, not rebuilt without it.
	lab := protocol.Decision{ID: "lab-1", Source: "172.29.50.13/32", Action: protocol.ActionDrop, Service: "rpc", Transport: "tcp", DestinationPorts: []uint16{443}, ExpiresAt: at.Add(time.Minute), ReasonCode: "verified_multi_node_abuse"}
	if err := db.PublishApprovedDecision("rpc", []string{"node-a", "node-b"}, lab, "k", key, nil, at); err != nil {
		t.Fatal(err)
	}
	if _, d := snap(at.Add(45 * time.Second)); len(d) != 2 {
		t.Fatalf("refresh dropped the lab approval: %+v", d)
	}
}

// #44: 5,000 bans plus a prefix reach every node as one compact set within
// the envelope bound; a prefix overlapping never-ban is rejected per entry;
// distinct scopes are capped; rejections are totalled for metrics.
func TestBulkBansSignAsOneSet(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "private", "c.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	public, key, _ := ed25519.GenerateKey(nil)
	fleetPub, fleetKey, _ := ed25519.GenerateKey(nil)
	keys := map[string]ed25519.PublicKey{"fleet": fleetPub}
	now := time.Now().UTC()
	if _, err := db.UpdateNeverBan([]protocol.Protection{{CIDR: "198.51.100.7/32", Category: protocol.ProtectionPeers}}, false, "uid:1", "peer", "fleet", fleetKey, now, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	scope := BanScope{Service: "rpc", Transport: "tcp", Ports: []uint16{443}}
	sources := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.51.100.0/24")}
	for i := range 5000 {
		sources = append(sources, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18 + byte(i>>16), byte(i >> 8), byte(i)}), 32))
	}
	start := time.Now()
	res, err := db.AddManualBans("rpc", scope, sources, time.Hour, "uid:1", "INC-2", keys, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("5,002-entry ban stored in %s", time.Since(start))
	if len(res.Accepted) != 5001 || res.Rejected["198.51.100.0/24"] != string(protocol.ReasonProtectedSource) {
		t.Fatalf("accepted=%d rejected=%v", len(res.Accepted), res.Rejected)
	}
	if err := db.AuditManualBan("rpc", scope, res, "hash", "uid:1", "INC-2", time.Hour, now); err != nil {
		t.Fatal(err)
	}
	wire, _, err := db.Snapshot("node-a", "rpc", "k", key, now)
	if err != nil {
		t.Fatal(err)
	}
	if size := len(wire.PayloadBase64); size > protocol.MaxEnvelopeBytes/2 {
		t.Fatalf("5,001-entry snapshot payload is %d bytes", size)
	}
	snap, err := protocol.VerifySignedSnapshot(wire, map[string]ed25519.PublicKey{"k": public}, protocol.Audience{NodeID: "node-a", ServiceGroup: "rpc"}, 0, now)
	if err != nil || len(snap.Decisions) != 5001 {
		t.Fatalf("decisions=%d %v", len(snap.Decisions), err)
	}
	// One more scope is fine; past MaxGroupScopes new scopes are refused per entry.
	for port := range uint16(MaxGroupScopes) {
		res, err = db.AddManualBans("rpc", BanScope{Service: "rpc", Transport: "tcp", Ports: []uint16{1000 + port}}, sources[2:3], time.Hour, "uid:1", "x", keys, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	if res.Rejected[sources[2].String()] != "group_scope_capacity" {
		t.Fatalf("scope cap: %+v", res)
	}
	if err := db.AuditManualBan("rpc", scope, res, "hash", "uid:1", "x", time.Hour, now); err != nil {
		t.Fatal(err)
	}
	active, rejected, err := db.ManualBanStats(now)
	if err != nil || active["rpc"] != 5001+MaxGroupScopes-1 || rejected["protected_source"] != 1 || rejected["group_scope_capacity"] != 1 {
		t.Fatalf("stats active=%v rejected=%v %v", active, rejected, err)
	}
}

// A ban ending inside the snapshot is rounded down, never enforced late.
func TestManualSetsNeverOutliveTheirBan(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "private", "c.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 12, 3, 12, 0, 5, 0, time.UTC)
	scope := BanScope{Service: "rpc", Transport: "tcp", Ports: []uint16{443}}
	for i, ttl := range []time.Duration{time.Minute + 50*time.Second, time.Minute + 54*time.Second, time.Hour} {
		at := now.Add(-time.Minute)
		if _, err := db.AddManualBans("rpc", scope, []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}), 32)}, ttl, "uid:1", "x", nil, at); err != nil {
			t.Fatal(err)
		}
	}
	sets, err := db.manualSets("rpc", now, now.Add(SnapshotLifetime))
	if err != nil {
		t.Fatal(err)
	}
	// 12:00:55 and 12:00:59 both round down to 12:00:30; the hour ban takes the snapshot expiry.
	if len(sets) != 2 || len(sets[0].Sources) != 2 || !sets[0].ExpiresAt.Equal(time.Date(2026, 12, 3, 12, 0, 30, 0, time.UTC)) || !sets[1].ExpiresAt.Equal(now.Add(SnapshotLifetime)) {
		t.Fatalf("sets %+v", sets)
	}
}
