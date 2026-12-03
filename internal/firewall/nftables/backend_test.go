package nftables

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maestroi/Fleetguard/internal/safety"
	"github.com/maestroi/Fleetguard/pkg/protocol"
)

// fakeNft keeps the owned table as parsed from the scripts it is fed and
// lists it back in nft's JSON shape (`nft -j list table`).
type fakeNft struct {
	sets   map[string][]string // set name -> elements as written
	rules  []string            // "set proto port"
	writes int
	fail   bool
}

var (
	setLine  = regexp.MustCompile(`set (\w+) \{[^}]*elements = \{ ([^}]*) \}`)
	ruleLine = regexp.MustCompile(`ip saddr @(\w+) (tcp|udp) dport (\d+) drop`)
)

func (f *fakeNft) exec(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
	switch strings.Join(args, " ") {
	case "-j list tables":
		objs := []any{map[string]any{"metainfo": map[string]any{"json_schema_version": 1}}, map[string]any{"table": map[string]any{"family": "inet", "name": "firewalld", "handle": 1}}}
		if f.sets != nil {
			objs = append(objs, map[string]any{"table": map[string]any{"family": "inet", "name": Table, "handle": 2}})
		}
		return json.Marshal(map[string]any{"nftables": objs})
	case "-j list table inet " + Table:
		objs := []any{map[string]any{"table": map[string]any{"family": "inet", "name": Table}}}
		names := make([]string, 0, len(f.sets))
		for n := range f.sets {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			elems := []any{}
			for _, e := range f.sets[n] {
				if addr, bits, ok := strings.Cut(e, "/"); ok && bits != "32" {
					l, _ := strconv.Atoi(bits)
					elems = append(elems, map[string]any{"prefix": map[string]any{"addr": addr, "len": l}})
				} else {
					elems = append(elems, addr)
				}
			}
			objs = append(objs, map[string]any{"set": map[string]any{"family": "inet", "name": n, "table": Table, "type": "ipv4_addr", "flags": []string{"interval"}, "elem": elems}})
		}
		if len(f.rules) > 0 {
			objs = append(objs, map[string]any{"chain": map[string]any{"family": "inet", "table": Table, "name": "input", "type": "filter", "hook": "input", "prio": -10, "policy": "accept"}})
		}
		for _, r := range f.rules {
			p := strings.Fields(r)
			port, _ := strconv.Atoi(p[2])
			objs = append(objs, map[string]any{"rule": map[string]any{"family": "inet", "table": Table, "chain": "input", "expr": []any{
				map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "ip", "field": "saddr"}}, "right": "@" + p[0]}},
				map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": p[1], "field": "dport"}}, "right": port}},
				map[string]any{"drop": nil},
			}}})
		}
		return json.Marshal(map[string]any{"nftables": objs})
	case "-f -":
		if f.fail {
			return nil, errors.New("nft: transaction refused")
		}
		f.writes++
		script := string(stdin)
		if !strings.HasPrefix(script, "table inet fleetguard\ndelete table inet fleetguard\n") {
			return nil, fmt.Errorf("script does not replace the owned table: %q", script)
		}
		f.sets, f.rules = nil, nil
		if !strings.Contains(script, "table inet fleetguard {") {
			return nil, nil
		}
		f.sets = map[string][]string{}
		for _, m := range setLine.FindAllStringSubmatch(script, -1) {
			f.sets[m[1]] = strings.Split(m[2], ", ")
		}
		for _, m := range ruleLine.FindAllStringSubmatch(script, -1) {
			f.rules = append(f.rules, m[1]+" "+m[2]+" "+m[3])
		}
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected nft %v", args)
}

func newBackend(t *testing.T, f *fakeNft, now time.Time) *Backend {
	t.Helper()
	b, err := New(Options{
		Audience: protocol.Audience{NodeID: "lab-node-a", ServiceGroup: "lab-ssh"},
		Policy: safety.Policy{Mode: "enforce", ProtectedCIDRs: []string{"10.0.0.0/8"},
			ServiceScopes:         []safety.ServiceScope{{ServiceGroup: "lab-ssh", Service: "ssh", Transport: protocol.TransportTCP, Ports: []uint16{22, 2222}}},
			MaxDecisionTTLSeconds: 120, MaxDecisions: protocol.MaxDecisions},
		HostINPUTVerified: true, Exec: f.exec, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decision(id, source string, now time.Time, ports ...uint16) protocol.Decision {
	return protocol.Decision{ID: id, Source: source, Action: protocol.ActionDrop, Service: "ssh", Transport: protocol.TransportTCP,
		DestinationPorts: ports, ExpiresAt: now.Add(time.Minute), ReasonCode: "operator_manual_ban"}
}

func TestReconcileReplacesOnlyTheOwnedTableAndVerifiesReadback(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	f := &fakeNft{}
	b := newBackend(t, f, now)
	ctx := context.Background()
	desired := []protocol.Decision{
		decision("a", "203.0.113.7/32", now, 22, 2222),
		decision("b", "203.0.113.0/24", now, 2222), // covers a on 2222: collapsed
		decision("c", "198.51.100.9/32", now, 22),
	}
	got, err := b.Reconcile(ctx, desired)
	if err != nil || len(got.Decisions) != 3 || got.Simulated {
		t.Fatalf("reconcile: %+v %v", got, err)
	}
	if !slices.Equal(f.sets["tcp_22"], []string{"198.51.100.9/32", "203.0.113.7/32"}) || !slices.Equal(f.sets["tcp_2222"], []string{"203.0.113.0/24"}) || len(f.rules) != 2 {
		t.Fatalf("table: %v %v", f.sets, f.rules)
	}
	// An unchanged desired state is not rewritten.
	if _, err := b.Reconcile(ctx, desired); err != nil || f.writes != 1 {
		t.Fatalf("idempotent reconcile wrote again: writes=%d %v", f.writes, err)
	}
	if _, err := b.Inspect(ctx); err != nil {
		t.Fatal(err)
	}
	// Tampering is drift: Inspect reports it and the next reconcile repairs it.
	f.sets["tcp_22"] = f.sets["tcp_22"][:1]
	if _, err := b.Inspect(ctx); !errors.Is(err, ErrDrift) {
		t.Fatalf("inspect after tamper: %v", err)
	}
	if _, err := b.Reconcile(ctx, desired); err != nil || f.writes != 2 || len(f.sets["tcp_22"]) != 2 {
		t.Fatalf("repair: writes=%d %v", f.writes, err)
	}
	// The local gate still runs: a protected source refuses the write.
	if _, err := b.Reconcile(ctx, append(desired, decision("d", "10.1.2.3/32", now, 22))); err == nil || f.writes != 2 {
		t.Fatalf("protected source written: %v", err)
	}
	if err := b.RemoveOwned(ctx); err != nil || f.sets != nil || f.writes != 3 {
		t.Fatalf("remove owned: %v %v", f.sets, err)
	}
	if err := b.RemoveOwned(ctx); err != nil || f.sets != nil {
		t.Fatalf("second remove: %v", err)
	}
}

func TestBulkReconcileAndFailedTransaction(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	f := &fakeNft{}
	b := newBackend(t, f, now)
	desired := make([]protocol.Decision, 0, 5000)
	for i := range 5000 {
		desired = append(desired, decision("m"+strconv.Itoa(i), netip.AddrFrom4([4]byte{198, 18 + byte(i>>16), byte(i >> 8), byte(i)}).String()+"/32", now, 22, 2222))
	}
	if _, err := b.Reconcile(context.Background(), desired); err != nil || len(f.sets["tcp_22"]) != 5000 || len(f.sets["tcp_2222"]) != 5000 {
		t.Fatalf("bulk: %d %v", len(f.sets["tcp_22"]), err)
	}
	f.fail = true
	if _, err := b.Reconcile(context.Background(), desired[:10]); err == nil {
		t.Fatal("failed nft transaction reported success")
	}
	if len(f.sets["tcp_22"]) != 5000 {
		t.Fatal("a failed transaction must leave the previous table intact")
	}
}

func TestUnattestedHostRefusesWritesButCleansUp(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	f := &fakeNft{sets: map[string][]string{"tcp_22": {"203.0.113.7/32"}}, rules: []string{"tcp_22 tcp 22"}}
	b := newBackend(t, f, now)
	b.options.HostINPUTVerified = false
	if _, err := b.Reconcile(context.Background(), []protocol.Decision{decision("a", "203.0.113.8/32", now, 22)}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unattested write: %v", err)
	}
	if err := b.RemoveOwned(context.Background()); err != nil || f.sets != nil {
		t.Fatalf("cleanup must not need attestation: %v", err)
	}
}
