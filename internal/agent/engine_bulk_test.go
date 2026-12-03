package agent

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/maestroi/Fleetguard/pkg/protocol"
)

// #44: a 5,000-entry bulk set applies on the agent; protected entries and
// prefixes the backend cannot hold are withheld one at a time.
func TestBulkSetWithholdsPerEntryAndAppliesTheRest(t *testing.T) {
	e, _, now, priv, fake := fixture(t, "enforce")
	e.options.Policy.MaxDecisions = protocol.MaxDecisions
	sources := make([]string, 0, 5000)
	for i := range 4997 {
		sources = append(sources, netip.AddrFrom4([4]byte{198, 18 + byte(i>>16), byte(i >> 8), byte(i)}).String()+"/32")
	}
	// local protected CIDR, controller IP, and a prefix firewalld hash:ip cannot hold
	sources = append(sources, "10.1.2.3/32", "198.51.100.2/32", "203.0.113.0/24")
	signed, err := protocol.SignSnapshot(protocol.Snapshot{Schema: protocol.SchemaVersion, Revision: 1, IssuedAt: *now, ExpiresAt: now.Add(90 * time.Second),
		Audience: protocol.Audience{ServiceGroup: "lab-ssh"}, Decisions: []protocol.Decision{}, KeyID: "lab-key",
		Sets: []protocol.DecisionSet{{ID: "manual-bulk", Sources: sources, Action: protocol.ActionDrop, Service: "ssh", Transport: protocol.TransportTCP,
			DestinationPorts: []uint16{2222}, ExpiresAt: now.Add(90 * time.Second), ReasonCode: "operator_manual_ban"}}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := e.Accept(context.Background(), signed)
	if err != nil || ack.State != protocol.StatePartial || ack.Reason != protocol.ReasonProtectedSource {
		t.Fatalf("bulk accept: %+v %v", ack, err)
	}
	st := e.Status()
	if len(fake.applied) != 4997 || st.LocalWithheld != 2 || st.UnsupportedWithheld != 1 || st.RejectedLocalProtected != 2 || st.RejectedUnsupported != 1 {
		t.Fatalf("applied %d, status %+v", len(fake.applied), st)
	}
	// A backend that holds prefixes (nftables) applies the /24 as well.
	e.options.BackendName = "nftables"
	if err := e.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := e.Status(); len(fake.applied) != 4998 || st.UnsupportedWithheld != 0 || st.LocalWithheld != 2 {
		t.Fatalf("nftables applied %d, status %+v", len(fake.applied), st)
	}
}
