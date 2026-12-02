package exposure

import (
	"testing"
	"time"
)

// Every role profile in examples/exposure/chains.json must: produce no findings
// on a compliant simulated node, flag each forbidden public port when exposed,
// and flag each required port when it goes down. New profiles are covered
// automatically.
func TestSimulatedNodesForEveryChainProfile(t *testing.T) {
	library := readExample(t, "chains")
	now := time.Now().UTC()
	roles := 0
	for _, p := range library.Profiles {
		if p.Role == "" {
			continue
		}
		roles++
		doc := library
		doc.Role, doc.Assigned = p.Role, []string{p.Name}
		effective, err := Compile(doc, now)
		if err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		if r, _ := Evaluate(effective, Simulate(effective, now, nil, nil)); len(r.Findings) != 0 {
			t.Fatalf("%s: compliant node has findings: %+v", p.Name, r.Findings)
		}
		for _, rule := range effective.Rules {
			if rule.Direction != "ingress" || rule.Source != "public" {
				continue
			}
			port := Port{rule.Transport, rule.Ports.From}
			switch rule.Intent {
			case "forbidden":
				r, _ := Evaluate(effective, Simulate(effective, now, []Port{port}, nil))
				if !hasCode(r, "forbidden_exposure", port.Port) {
					t.Fatalf("%s: exposed %s/%d not flagged: %+v", p.Name, port.Transport, port.Port, r.Findings)
				}
			case "required":
				r, _ := Evaluate(effective, Simulate(effective, now, nil, []Port{port}))
				if !hasCode(r, "required_port_unavailable", port.Port) {
					t.Fatalf("%s: down %s/%d not flagged: %+v", p.Name, port.Transport, port.Port, r.Findings)
				}
			}
		}
	}
	if roles < 15 {
		t.Fatalf("expected the chain library to cover many roles, got %d", roles)
	}
}

func TestParsePorts(t *testing.T) {
	if p, err := ParsePorts("tcp/8545, udp/30303"); err != nil || len(p) != 2 || p[1].Port != 30303 {
		t.Fatal(p, err)
	}
	for _, bad := range []string{"tcp", "icmp/1", "tcp/0", "tcp/70000"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}
