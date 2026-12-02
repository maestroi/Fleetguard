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
		if got[0].ExpiresAt.After(now.Add(2 * time.Minute)) {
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
	for i := 0; i < protocol.MaxDecisions+3; i++ {
		sources = append(sources, netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 32))
	}
	res, err := db.AddManualBans("g", BanScope{Service: "s", Transport: "tcp", Ports: []uint16{22}}, sources, time.Hour, "uid:1", "flood", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Accepted) != protocol.MaxDecisions || len(res.Rejected) != 3 {
		t.Fatalf("accepted=%d rejected=%d", len(res.Accepted), len(res.Rejected))
	}
	if _, err := db.AddManualBans("g", BanScope{Service: "s", Transport: "tcp", Ports: []uint16{22}}, sources[:1], 48*time.Hour, "uid:1", "x", nil, now); err == nil {
		t.Fatal("accepted a TTL over 24h")
	}
}
