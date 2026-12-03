// Package protocol defines versioned, data-only Fleetguard evidence and policy
// contracts. It is not a firewall implementation. Callers must authenticate
// network peers and apply local safety policy independently.
package protocol

import (
	"fmt"
	"net/netip"
	"strconv"
	"time"
)

const (
	SchemaVersion    = 1
	MaxEventBytes    = 16 << 10
	MaxSnapshotBytes = 512 << 10
	MaxEnvelopeBytes = 704 << 10 // base64 of MaxSnapshotBytes plus envelope
	// MaxDecisions bounds a snapshot's entries after sets are expanded: one
	// per Decision plus one per set source (#44: 10,000 bans per group).
	MaxDecisions = 10_000
	MaxSets      = 256
	// MinPrefixBits is the widest source prefix a decision may drop.
	MinPrefixBits       = 16
	MaxPortsPerDecision = 16
	MaxPortsPerEvent    = 32
	MaxSnapshotTTL      = 5 * time.Minute
	MaxEventAge         = 10 * time.Minute
	MaxClockSkew        = 30 * time.Second
	MaxEventWindow      = 5 * time.Minute
	MaxEventAttempts    = 1_000_000
)

type Transport string

const (
	TransportTCP Transport = "tcp"
	TransportUDP Transport = "udp"
)

// Proof levels describe *claims*, not independently verified trust. The
// controller must bind the reporting node to authenticated transport identity
// and must not promote raw network logs to automatic fleet bans.
type ProofLevel string

const (
	ProofUnverifiedLog         ProofLevel = "unverified_network_log"
	ProofEstablishedConnection ProofLevel = "established_connection"
	ProofApplicationVerified   ProofLevel = "application_verified"
)

// Evidence is reported by an agent. NodeID is untrusted on its own: the server
// must compare it to its independently authenticated connection identity.
type Evidence struct {
	Schema           int        `json:"schema"`
	EventID          string     `json:"event_id"`
	NodeID           string     `json:"node_id"`
	DedupKey         string     `json:"dedup_key"`
	ObservedAt       time.Time  `json:"observed_at"`
	WindowSeconds    int        `json:"window_seconds"`
	SourceIP         string     `json:"source_ip"`
	Service          string     `json:"service"`
	Transport        Transport  `json:"transport"`
	DestinationPorts []uint16   `json:"destination_ports"`
	Observation      string     `json:"observation"`
	Attempts         int        `json:"attempts"`
	ProofLevel       ProofLevel `json:"proof_level"`
}

// Audience explicitly identifies a service group and optionally a single node.
// An absent NodeID means the snapshot is intended for *all* nodes that the
// server has independently authorized as members of ServiceGroup.
type Audience struct {
	ServiceGroup string `json:"service_group"`
	NodeID       string `json:"node_id,omitempty"`
}

type Action string

const ActionDrop Action = "drop"

// Decision is a scoped proposal, never a command. No command or shell field is
// permitted; unknown fields fail the canonical verification check.
type Decision struct {
	ID               string    `json:"id"`
	Source           string    `json:"source"` // canonical IPv4 prefix, /16-/32
	Action           Action    `json:"action"`
	Service          string    `json:"service"`
	Transport        Transport `json:"transport"`
	DestinationPorts []uint16  `json:"destination_ports"`
	ExpiresAt        time.Time `json:"expires_at"`
	ReasonCode       string    `json:"reason_code"`
}

// DecisionSet is the compact wire form of many decisions that share one
// scope, expiry and reason (#44 bulk bans). Verification expands it into one
// Decision per source, with ID "<set id>:<source>", so every consumer still
// checks and withholds entries one at a time.
type DecisionSet struct {
	ID               string    `json:"id"`
	Sources          []string  `json:"sources"`
	Action           Action    `json:"action"`
	Service          string    `json:"service"`
	Transport        Transport `json:"transport"`
	DestinationPorts []uint16  `json:"destination_ports"`
	ExpiresAt        time.Time `json:"expires_at"`
	ReasonCode       string    `json:"reason_code"`
}

type Snapshot struct {
	Schema    int        `json:"schema"`
	Revision  uint64     `json:"revision"`
	IssuedAt  time.Time  `json:"issued_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	Audience  Audience   `json:"audience"`
	Decisions []Decision `json:"decisions"`
	// Sets is omitted when empty, so snapshots without sets keep the exact
	// slice-1 canonical bytes. Agents older than #44 slice 2 reject sets.
	Sets  []DecisionSet `json:"sets,omitempty"`
	KeyID string        `json:"key_id"`
}

// SetEntryID names the decision a set expands to for one source.
func SetEntryID(setID string, source netip.Prefix) string {
	if source.Bits() == 32 {
		return setID + ":" + source.Addr().String()
	}
	return setID + ":" + source.Addr().String() + "-" + strconv.Itoa(source.Bits())
}

// expand returns the snapshot with every set flattened into Decisions.
// Callers validate the set fields first; sources that fail to parse are
// kept verbatim so decision validation rejects them.
func (s Snapshot) expand() Snapshot {
	if len(s.Sets) == 0 {
		return s
	}
	n := len(s.Decisions)
	for _, set := range s.Sets {
		n += len(set.Sources)
	}
	out := make([]Decision, 0, n)
	out = append(out, s.Decisions...)
	for _, set := range s.Sets {
		for _, raw := range set.Sources {
			id := set.ID + ":" + raw
			if p, err := netip.ParsePrefix(raw); err == nil {
				id = SetEntryID(set.ID, p)
			}
			out = append(out, Decision{ID: id, Source: raw, Action: set.Action, Service: set.Service, Transport: set.Transport,
				DestinationPorts: set.DestinationPorts, ExpiresAt: set.ExpiresAt, ReasonCode: set.ReasonCode})
		}
	}
	s.Decisions, s.Sets = out, nil
	return s
}

// SignedSnapshot retains exact signed bytes in base64: never reconstruct a
// signature input by re-marshaling an untrusted JSON object.
type SignedSnapshot struct {
	PayloadBase64   string `json:"payload_b64"`
	SignatureBase64 string `json:"signature_b64"`
}

type DecisionState string

const (
	StateReceived  DecisionState = "received"
	StateValidated DecisionState = "validated"
	StateApplied   DecisionState = "applied"
	StateRejected  DecisionState = "rejected"
	StateError     DecisionState = "error"
	// StatePartial means the snapshot was accepted but some decisions were
	// withheld by protections; it is never reported as fully applied.
	StatePartial DecisionState = "partially_applied"
)

type ReasonCode string

const (
	ReasonMalformed        ReasonCode = "malformed"
	ReasonOversized        ReasonCode = "oversized"
	ReasonInvalidSchema    ReasonCode = "invalid_schema"
	ReasonInvalidEvidence  ReasonCode = "invalid_evidence"
	ReasonInvalidDecision  ReasonCode = "invalid_decision"
	ReasonUnknownSigner    ReasonCode = "unknown_signer"
	ReasonInvalidSignature ReasonCode = "invalid_signature"
	ReasonNotCanonical     ReasonCode = "not_canonical"
	ReasonExpired          ReasonCode = "expired"
	ReasonClockSkew        ReasonCode = "clock_skew"
	ReasonReplay           ReasonCode = "replay"
	ReasonScopeMismatch    ReasonCode = "scope_mismatch"
	ReasonProtectedSource  ReasonCode = "protected_source"
	ReasonProtectionStale  ReasonCode = "protection_stale"
	// ReasonUnsupportedSource marks entries the local backend cannot
	// enforce (prefixes on the firewalld hash:ip backend); withheld per entry.
	ReasonUnsupportedSource ReasonCode = "unsupported_source"
)

type Acknowledgement struct {
	Schema   int           `json:"schema"`
	NodeID   string        `json:"node_id"`
	Revision uint64        `json:"revision"`
	State    DecisionState `json:"state"`
	Reason   ReasonCode    `json:"reason,omitempty"`
}

type ProtocolError struct {
	Code   ReasonCode
	Detail string
}

func (e *ProtocolError) Error() string { return fmt.Sprintf("protocol %s: %s", e.Code, e.Detail) }
func fail(code ReasonCode, format string, args ...any) error {
	return &ProtocolError{Code: code, Detail: fmt.Sprintf(format, args...)}
}
