// Package nftables enforces Fleetguard drops in one Fleetguard-owned nftables
// table, replaced atomically with `nft -f`. It exists for bulk bans (#44):
// firewalld 2.x writes runtime ipset entries one D-Bus call at a time (about
// 90 s for 5,000 entries on the lab VM) while an nft transaction of the same
// set takes about 35 ms, and firewalld leaves a separate table alone on
// reload and restart (docs/PERFORMANCE_RESULTS.md).
//
// The backend only ever creates, replaces or deletes `table inet fleetguard`.
// It never reads, edits or flushes another table, so firewalld's own rules
// and every other tool's rules stay untouched.
package nftables

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/maestroi/Fleetguard/internal/firewall"
	"github.com/maestroi/Fleetguard/internal/safety"
	"github.com/maestroi/Fleetguard/pkg/protocol"
)

// Table is the only nftables object this backend owns.
const Table = "fleetguard"

var (
	ErrUnsupported = errors.New("nftables backend: unsupported or unverified INPUT configuration")
	ErrDrift       = errors.New("nftables backend: live table differs from accepted desired state")
)

// Exec runs nft with args and optional stdin and returns stdout. Tests
// replace it; production uses RunNft.
type Exec func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)

// RunNft executes /usr/sbin/nft directly, never through a shell.
func RunNft(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

type Options struct {
	Audience protocol.Audience
	Policy   safety.Policy
	// Set ONLY after a disposable VM verifies that an input-hook drop at
	// priority filter-10 covers the host's INPUT path and management access.
	HostINPUTVerified bool
	Exec              Exec
	Now               func() time.Time
}

type Backend struct {
	mu         sync.Mutex
	options    Options
	known      []protocol.Decision
	knownValid bool // false in a new process until the first full reconcile
}

var _ firewall.Backend = (*Backend)(nil)

func New(o Options) (*Backend, error) {
	if o.Audience.NodeID == "" || o.Audience.ServiceGroup == "" {
		return nil, errors.New("nftables backend: explicit audience is required")
	}
	if err := o.Policy.Validate(); err != nil {
		return nil, fmt.Errorf("nftables backend: invalid local policy: %w", err)
	}
	if o.Exec == nil {
		o.Exec = RunNft
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Backend{options: o}, nil
}

func (b *Backend) probe(ctx context.Context) (firewall.Capabilities, error) {
	if !b.options.HostINPUTVerified {
		return firewall.Capabilities{}, fmt.Errorf("%w: operator has not attested host INPUT packet path", ErrUnsupported)
	}
	if _, err := b.options.Exec(ctx, nil, "-j", "list", "tables"); err != nil {
		return firewall.Capabilities{}, fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	return firewall.Capabilities{IPv4: true, ScopedPorts: true}, nil
}

func (b *Backend) Capabilities(ctx context.Context) (firewall.Capabilities, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.probe(ctx)
}

// key names one set and rule: drops from the set's sources to one port.
type key struct {
	transport protocol.Transport
	port      uint16
}

func (k key) set() string { return string(k.transport) + "_" + strconv.Itoa(int(k.port)) }

// state maps each port to its sources, sorted, with sources already covered
// by a wider prefix removed (an interval set refuses overlapping elements).
type state map[key][]netip.Prefix

func desiredState(decisions []protocol.Decision) (state, error) {
	raw := map[key][]netip.Prefix{}
	for _, d := range decisions {
		source, err := netip.ParsePrefix(d.Source)
		if err != nil || !protocol.ValidSource(d.Source) {
			return nil, fmt.Errorf("nftables backend: invalid source %q", d.Source)
		}
		if d.Transport != protocol.TransportTCP && d.Transport != protocol.TransportUDP {
			return nil, errors.New("nftables backend: invalid transport")
		}
		for _, port := range d.DestinationPorts {
			k := key{d.Transport, port}
			raw[k] = append(raw[k], source)
		}
	}
	out := make(state, len(raw))
	for k, sources := range raw {
		out[k] = collapse(sources)
	}
	return out, nil
}

// collapse sorts canonical prefixes and drops duplicates and prefixes nested
// in a wider one. Canonical prefixes either nest or are disjoint, so after
// sorting by address (wider first) a nested prefix follows its container.
func collapse(in []netip.Prefix) []netip.Prefix {
	slices.SortFunc(in, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := in[:0]
	for _, p := range in {
		if n := len(out); n > 0 && out[n-1].Contains(p.Addr()) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (s state) equal(o state) bool {
	if len(s) != len(o) {
		return false
	}
	for k, v := range s {
		if !slices.Equal(v, o[k]) {
			return false
		}
	}
	return true
}

// script replaces the owned table in one atomic nft transaction. The leading
// `table` line makes `delete` safe when the table does not exist yet.
func script(s state) []byte {
	var w bytes.Buffer
	fmt.Fprintf(&w, "table inet %s\ndelete table inet %s\n", Table, Table)
	if len(s) == 0 {
		return w.Bytes()
	}
	keys := make([]key, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b key) int { return strings.Compare(a.set(), b.set()) })
	fmt.Fprintf(&w, "table inet %s {\n", Table)
	for _, k := range keys {
		fmt.Fprintf(&w, "\tset %s {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { ", k.set())
		for i, p := range s[k] {
			if i > 0 {
				w.WriteString(", ")
			}
			w.WriteString(p.String())
		}
		w.WriteString(" }\n\t}\n")
	}
	fmt.Fprintf(&w, "\tchain input {\n\t\ttype filter hook input priority filter - 10; policy accept;\n")
	for _, k := range keys {
		fmt.Fprintf(&w, "\t\tip saddr @%s %s dport %d drop\n", k.set(), k.transport, k.port)
	}
	w.WriteString("\t}\n}\n")
	return w.Bytes()
}

// observe reads the owned table back from the kernel. It accepts only the
// exact shape script writes; anything else is drift, so a tampered table is
// replaced rather than trusted.
func (b *Backend) observe(ctx context.Context) (state, error) {
	tables, err := b.options.Exec(ctx, nil, "-j", "list", "tables")
	if err != nil {
		return nil, err
	}
	var list struct {
		Nftables []struct {
			Table *struct{ Family, Name string } `json:"table"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(tables, &list); err != nil {
		return nil, fmt.Errorf("parse nft tables: %w", err)
	}
	found := false
	for _, o := range list.Nftables {
		found = found || (o.Table != nil && o.Table.Family == "inet" && o.Table.Name == Table)
	}
	if !found {
		return state{}, nil
	}
	raw, err := b.options.Exec(ctx, nil, "-j", "list", "table", "inet", Table)
	if err != nil {
		return nil, err
	}
	return parseTable(raw)
}

type nftObject struct {
	Set *struct {
		Name  string            `json:"name"`
		Type  string            `json:"type"`
		Flags []string          `json:"flags"`
		Elem  []json.RawMessage `json:"elem"`
	} `json:"set"`
	Chain *struct {
		Name   string `json:"name"`
		Type   string `json:"type"`
		Hook   string `json:"hook"`
		Prio   int    `json:"prio"`
		Policy string `json:"policy"`
	} `json:"chain"`
	Rule *struct {
		Chain string            `json:"chain"`
		Expr  []json.RawMessage `json:"expr"`
	} `json:"rule"`
}

func parseTable(raw []byte) (state, error) {
	var doc struct {
		Nftables []nftObject `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse nft table: %w", err)
	}
	sets := map[string][]netip.Prefix{}
	out := state{}
	chains := 0
	for _, o := range doc.Nftables {
		switch {
		case o.Set != nil:
			if o.Set.Type != "ipv4_addr" || !slices.Equal(o.Set.Flags, []string{"interval"}) {
				return nil, fmt.Errorf("%w: set %s type or flags", ErrDrift, o.Set.Name)
			}
			sources := make([]netip.Prefix, 0, len(o.Set.Elem))
			for _, e := range o.Set.Elem {
				p, err := parseElem(e)
				if err != nil {
					return nil, fmt.Errorf("%w: set %s: %v", ErrDrift, o.Set.Name, err)
				}
				sources = append(sources, p)
			}
			sets[o.Set.Name] = collapse(sources)
		case o.Chain != nil:
			chains++
			c := o.Chain
			if c.Name != "input" || c.Type != "filter" || c.Hook != "input" || c.Prio != -10 || c.Policy != "accept" {
				return nil, fmt.Errorf("%w: unexpected chain %s", ErrDrift, c.Name)
			}
		case o.Rule != nil:
			k, set, err := parseRule(o.Rule.Expr)
			if err != nil || o.Rule.Chain != "input" || set != k.set() {
				return nil, fmt.Errorf("%w: unexpected rule", ErrDrift)
			}
			if _, dup := out[k]; dup {
				return nil, fmt.Errorf("%w: duplicate rule", ErrDrift)
			}
			out[k] = nil
		}
	}
	if chains > 1 || (chains == 0 && len(out) > 0) || len(sets) != len(out) {
		return nil, fmt.Errorf("%w: sets and rules disagree", ErrDrift)
	}
	for k := range out {
		sources, ok := sets[k.set()]
		if !ok || len(sources) == 0 {
			return nil, fmt.Errorf("%w: rule without set", ErrDrift)
		}
		out[k] = sources
	}
	return out, nil
}

// parseElem reads "1.2.3.4" or {"prefix":{"addr":"1.2.3.0","len":24}}.
func parseElem(raw json.RawMessage) (netip.Prefix, error) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return netip.Prefix{}, fmt.Errorf("element %q", s)
		}
		return netip.PrefixFrom(a, 32), nil
	}
	var p struct {
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
	}
	if err := json.Unmarshal(raw, &p); err != nil || p.Prefix == nil {
		return netip.Prefix{}, fmt.Errorf("element %s", raw)
	}
	prefix, err := netip.ParsePrefix(p.Prefix.Addr + "/" + strconv.Itoa(p.Prefix.Len))
	if err != nil || !protocol.ValidSource(prefix.String()) {
		return netip.Prefix{}, fmt.Errorf("element %s", raw)
	}
	return prefix, nil
}

// parseRule recognises exactly `ip saddr @<set> <tcp|udp> dport <port> drop`.
func parseRule(exprs []json.RawMessage) (key, string, error) {
	type match struct {
		Match *struct {
			Op   string `json:"op"`
			Left struct {
				Payload *struct{ Protocol, Field string } `json:"payload"`
			} `json:"left"`
			Right json.RawMessage `json:"right"`
		} `json:"match"`
	}
	if len(exprs) != 3 {
		return key{}, "", errors.New("rule shape")
	}
	var m [2]match
	for i, e := range exprs[:2] {
		if err := json.Unmarshal(e, &m[i]); err != nil {
			return key{}, "", err
		}
	}
	var verdict map[string]json.RawMessage // {"drop": null}; a null pointer field would not tell
	if err := json.Unmarshal(exprs[2], &verdict); err != nil || len(verdict) != 1 || verdict["drop"] == nil {
		return key{}, "", errors.New("rule verdict")
	}
	src, dport := m[0].Match, m[1].Match
	if src == nil || dport == nil || src.Op != "==" || dport.Op != "==" ||
		src.Left.Payload == nil || *src.Left.Payload != (struct{ Protocol, Field string }{"ip", "saddr"}) || dport.Left.Payload == nil || dport.Left.Payload.Field != "dport" {
		return key{}, "", errors.New("rule shape")
	}
	var set string
	if err := json.Unmarshal(src.Right, &set); err != nil || !strings.HasPrefix(set, "@") {
		return key{}, "", errors.New("rule set")
	}
	var port uint16
	if err := json.Unmarshal(dport.Right, &port); err != nil || port == 0 {
		return key{}, "", errors.New("rule port")
	}
	t := protocol.Transport(dport.Left.Payload.Protocol)
	if t != protocol.TransportTCP && t != protocol.TransportUDP {
		return key{}, "", errors.New("rule transport")
	}
	return key{t, port}, set[1:], nil
}

// validated drops expired decisions and re-runs the full local safety gate
// on the rest; an empty desired state is always allowed, for recovery.
func (b *Backend) validated(ctx context.Context, decisions []protocol.Decision) ([]protocol.Decision, error) {
	now := b.options.Now()
	live := make([]protocol.Decision, 0, len(decisions))
	for _, d := range decisions {
		if d.ExpiresAt.After(now) {
			live = append(live, d)
		}
	}
	if len(live) == 0 {
		return live, nil
	}
	caps, err := b.probe(ctx)
	if err != nil {
		return nil, err
	}
	// This synthetic container is NOT authority; it reuses the local gate.
	s := protocol.Snapshot{Schema: protocol.SchemaVersion, Revision: 1, IssuedAt: now, ExpiresAt: now.Add(protocol.MaxSnapshotTTL),
		Audience: b.options.Audience, Decisions: live, KeyID: "local-backend-preflight"}
	runtime := safety.Runtime{BackendName: "nftables", Verified: b.options.HostINPUTVerified, Capabilities: caps}
	if err := b.options.Policy.Authorize(s, b.options.Audience, now, runtime); err != nil {
		return nil, err
	}
	return live, nil
}

// Reconcile reads the owned table, replaces it atomically only when it
// differs from desired, and verifies the kernel readback.
func (b *Backend) Reconcile(ctx context.Context, desired []protocol.Decision) (firewall.AppliedState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return firewall.AppliedState{}, err
	}
	live, err := b.validated(ctx, desired)
	if err != nil {
		return firewall.AppliedState{}, err
	}
	want, err := desiredState(live)
	if err != nil {
		return firewall.AppliedState{}, err
	}
	if err := b.replace(ctx, want); err != nil {
		return firewall.AppliedState{}, err
	}
	b.known = slices.Clone(live)
	b.knownValid = true
	return firewall.AppliedState{ObservedAt: b.options.Now(), Decisions: slices.Clone(live)}, nil
}

func (b *Backend) replace(ctx context.Context, want state) error {
	current, err := b.observe(ctx)
	if err == nil && current.equal(want) {
		return nil
	}
	if err != nil && !errors.Is(err, ErrDrift) {
		return err
	}
	if _, err := b.options.Exec(ctx, script(want), "-f", "-"); err != nil {
		return err
	}
	actual, err := b.observe(ctx)
	if err != nil {
		return err
	}
	if !actual.equal(want) {
		return ErrDrift
	}
	return nil
}

// Inspect reads the kernel again; it never reports merely cached state.
func (b *Backend) Inspect(ctx context.Context) (firewall.AppliedState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, err := b.probe(ctx); err != nil {
		return firewall.AppliedState{}, err
	}
	actual, err := b.observe(ctx)
	if err != nil {
		return firewall.AppliedState{}, err
	}
	if !b.knownValid {
		if len(actual) > 0 {
			return firewall.AppliedState{}, ErrDrift
		}
		return firewall.AppliedState{ObservedAt: b.options.Now()}, nil
	}
	for _, d := range b.known {
		if !d.ExpiresAt.After(b.options.Now()) {
			return firewall.AppliedState{}, ErrDrift
		}
	}
	want, err := desiredState(b.known)
	if err != nil {
		return firewall.AppliedState{}, err
	}
	if !actual.equal(want) {
		return firewall.AppliedState{}, ErrDrift
	}
	return firewall.AppliedState{ObservedAt: b.options.Now(), Decisions: slices.Clone(b.known)}, nil
}

// RemoveOwned deletes the owned table and nothing else. It needs neither
// the controller nor the INPUT attestation, and it deletes before reading,
// so a broken readback never blocks emergency cleanup.
func (b *Backend) RemoveOwned(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, err := b.options.Exec(ctx, script(state{}), "-f", "-"); err != nil {
		return err
	}
	if actual, err := b.observe(ctx); err != nil || len(actual) != 0 {
		return errors.Join(ErrDrift, err)
	}
	b.known = nil
	b.knownValid = true
	return nil
}
