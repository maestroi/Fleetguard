package exposure

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/maestroi/Fleetguard/pkg/protocol"
)

// Port names one transport/port pair, written "tcp/8545".
type Port struct {
	Transport protocol.Transport
	Port      uint16
}

func ParsePorts(list string) ([]Port, error) {
	var out []Port
	for _, item := range strings.Split(list, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		transport, number, ok := strings.Cut(item, "/")
		port, err := strconv.ParseUint(number, 10, 16)
		if !ok || err != nil || port == 0 || (transport != "tcp" && transport != "udp") {
			return nil, fmt.Errorf("exposure: invalid port %q, want tcp/N or udp/N", item)
		}
		out = append(out, Port{protocol.Transport(transport), uint16(port)})
	}
	return out, nil
}

// Simulate builds the Observed state of a node that follows its effective
// profile: public required/permitted ports listen and probe reachable, and
// forbidden public ports run on loopback and probe blocked. expose adds
// reachable public paths (drift); down makes ports probe blocked (outage).
// ponytail: probes only the first port of a range; enough to exercise intent.
func Simulate(e Effective, at time.Time, expose, down []Port) Observed {
	o := Observed{Schema: SchemaVersion, ObservedAt: at,
		Coverage: Coverage{Listeners: true, Firewalld: true, Forwarding: true, External: true, Notes: []string{"simulated node"}}}
	blocked := map[Port]bool{}
	for _, p := range down {
		blocked[p] = true
	}
	add := func(p Port, bind, state string) {
		o.Listeners = append(o.Listeners, Listener{Transport: p.Transport, Port: p.Port, Bind: bind})
		o.Paths = append(o.Paths, Path{Direction: "ingress", Transport: p.Transport, Port: p.Port, Source: "public", State: state, Provenance: "external_probe"})
	}
	for _, r := range e.Rules {
		if r.Direction != "ingress" || r.Source != "public" {
			continue
		}
		p := Port{r.Transport, r.Ports.From}
		switch {
		case r.Intent == "forbidden":
			add(p, "loopback", "verified_blocked")
		case blocked[p]:
			add(p, "wildcard", "verified_blocked")
		default:
			add(p, "wildcard", "verified_reachable")
		}
	}
	for _, p := range expose {
		add(p, "wildcard", "verified_reachable")
	}
	return o
}
