//go:build linux && cgo

package store

/*
#include <sqlite3.h>
*/
import "C"

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/maestroi/Fleetguard/pkg/protocol"
)

// ManualBanReason is the decision reason code agents see for operator bans.
const ManualBanReason = "operator_manual_ban"

// manualIDPrefix marks manual decisions inside a snapshot.
const manualIDPrefix = "manual-"

const MaxManualBanTTL = 24 * time.Hour

// MaxGroupBans leaves one snapshot entry for a lab approval decision.
const MaxGroupBans = protocol.MaxDecisions - 1

// MaxGroupScopes bounds distinct active scopes per group. Each scope becomes
// at most maxExpiryBuckets sets, which keeps snapshots within protocol.MaxSets.
const (
	MaxGroupScopes   = 64
	expiryBucket     = 30 * time.Second
	maxExpiryBuckets = 4 // SnapshotLifetime / expiryBucket + 1
)

// BanScope is the service binding a manual ban drops traffic on. It must match
// a service scope in each agent's local safety policy or agents refuse it.
type BanScope struct {
	Service   string             `json:"service"`
	Transport protocol.Transport `json:"transport"`
	Ports     []uint16           `json:"ports"`
}

type ManualBan struct {
	ID        uint64    `json:"id"`
	Group     string    `json:"group"`
	Source    string    `json:"source"`
	Scope     BanScope  `json:"scope"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Actor     string    `json:"actor"`
	Reason    string    `json:"reason"`
}

// BanResult reports each requested entry. Rejections never block the others.
type BanResult struct {
	Accepted  []string          `json:"accepted"`
	Refreshed []string          `json:"refreshed"`
	Rejected  map[string]string `json:"rejected"`
	ExpiresAt time.Time         `json:"expires_at"`
}

func (b BanScope) validate() error {
	if b.Service == "" || len(b.Service) > 128 || (b.Transport != protocol.TransportTCP && b.Transport != protocol.TransportUDP) ||
		len(b.Ports) == 0 || len(b.Ports) > protocol.MaxPortsPerDecision {
		return errors.New("ban scope needs a service, tcp|udp and 1-16 ports")
	}
	for _, p := range b.Ports {
		if p == 0 {
			return errors.New("port 0 is invalid")
		}
	}
	return nil
}

func joinPorts(ports []uint16) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(int(p))
	}
	return strings.Join(s, ",")
}

// AddManualBans records operator bans for a whole group. Each source is a
// canonical IPv4 /16-/32 prefix already vetted by the caller; this checks the
// signed never-ban list per entry inside the transaction and caps active
// bans per group at MaxGroupBans and distinct scopes at MaxGroupScopes. Cached snapshots for the group are
// invalidated so every agent receives the change on its next poll.
func (s *DB) AddManualBans(group string, scope BanScope, sources []netip.Prefix, ttl time.Duration, actor, reason string, neverBanKeys map[string]ed25519.PublicKey, now time.Time) (BanResult, error) {
	if group == "" || ttl < time.Minute || ttl > MaxManualBanTTL || actor == "" || !validNeverBanMetadata(reason, 256) {
		return BanResult{}, errors.New("ban needs a group, a 1m-24h TTL, an actor and a printable reason")
	}
	if err := scope.validate(); err != nil {
		return BanResult{}, err
	}
	result := BanResult{Accepted: []string{}, Refreshed: []string{}, Rejected: map[string]string{}, ExpiresAt: now.Add(ttl).UTC()}
	ports := joinPorts(scope.Ports)
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.transaction(func() error {
		row, _, err := s.row("SELECT COUNT(*) FROM manual_bans WHERE group_id=? AND removed_at='' AND expires_at>?", group, instant(now))
		if err != nil {
			return err
		}
		active, _ := strconv.Atoi(row[0])
		row, _, err = s.row("SELECT COUNT(DISTINCT service||'/'||transport||'/'||ports), COALESCE(MAX(service=? AND transport=? AND ports=?),0) FROM manual_bans WHERE group_id=? AND removed_at='' AND expires_at>?",
			scope.Service, string(scope.Transport), ports, group, instant(now))
		if err != nil {
			return err
		}
		scopes, _ := strconv.Atoi(row[0])
		scopeFull := row[1] != "1" && scopes >= MaxGroupScopes
		for _, source := range sources {
			key := source.String()
			if _, done := result.Rejected[key]; done {
				continue
			}
			if err := s.checkNeverBan(source, neverBanKeys, now); err != nil {
				result.Rejected[key] = string(protocol.Reason(err))
				if result.Rejected[key] == "" {
					result.Rejected[key] = "never_ban_unavailable"
				}
				continue
			}
			changed, err := s.exec("UPDATE manual_bans SET expires_at=?,actor=?,reason=? WHERE group_id=? AND source=? AND service=? AND transport=? AND ports=? AND removed_at='' AND expires_at>?",
				instant(result.ExpiresAt), actor, reason, group, key, scope.Service, string(scope.Transport), ports, instant(now))
			if err != nil {
				return err
			}
			if changed > 0 {
				result.Refreshed = append(result.Refreshed, key)
				continue
			}
			if active >= MaxGroupBans {
				result.Rejected[key] = "group_ban_capacity"
				continue
			}
			if scopeFull {
				result.Rejected[key] = "group_scope_capacity"
				continue
			}
			if _, err := s.exec("INSERT INTO manual_bans(group_id,source,service,transport,ports,created_at,expires_at,removed_at,actor,reason) VALUES(?,?,?,?,?,?,?,'',?,?)",
				group, key, scope.Service, string(scope.Transport), ports, instant(now), instant(result.ExpiresAt), actor, reason); err != nil {
				return err
			}
			active++
			result.Accepted = append(result.Accepted, key)
		}
		return s.invalidateGroup(group, now)
	})
	return result, err
}

// RemoveManualBans ends active bans for the given sources, or every ban in
// the group only when all is true. It returns the sources removed.
func (s *DB) RemoveManualBans(group string, sources []netip.Prefix, all bool, actor, reason string, now time.Time) ([]string, error) {
	if group == "" || actor == "" || !validNeverBanMetadata(reason, 256) {
		return nil, errors.New("unban needs a group, an actor and a printable reason")
	}
	if all == (len(sources) > 0) {
		return nil, errors.New("unban needs either sources or all, not both or neither")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := []string{}
	err := s.transaction(func() error {
		active, err := s.manualBans(group, now)
		if err != nil {
			return err
		}
		want := map[string]bool{}
		for _, p := range sources {
			want[p.String()] = true
		}
		for _, b := range active {
			if !all && !want[b.Source] {
				continue
			}
			if _, err := s.exec("UPDATE manual_bans SET removed_at=? WHERE id=?", instant(now), strconv.FormatUint(b.ID, 10)); err != nil {
				return err
			}
			removed = append(removed, b.Source)
		}
		if _, err := s.exec("INSERT INTO audit(received_at,kind,node_id,detail) VALUES(?,?,?,?)", instant(now), "manual_unban", "",
			fmt.Sprintf("group=%s removed=%d actor=%s reason=%q", group, len(removed), actor, reason)); err != nil {
			return err
		}
		return s.invalidateGroup(group, now)
	})
	return removed, err
}

// AuditManualBan records one ban request (accepted or not) with its list hash,
// and adds its per-entry rejections to the totals exported as metrics.
func (s *DB) AuditManualBan(group string, scope BanScope, result BanResult, listSHA256, actor, reason string, ttl time.Duration, now time.Time) error {
	counts := map[string]int{}
	for _, why := range result.Rejected {
		counts[why]++
	}
	s.mu.Lock()
	err := s.transaction(func() error {
		for why, n := range counts {
			if _, err := s.exec("INSERT INTO manual_ban_rejections(reason,total) VALUES(?,?) ON CONFLICT(reason) DO UPDATE SET total=total+excluded.total", why, strconv.Itoa(n)); err != nil {
				return err
			}
		}
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.Audit("manual_ban", "", fmt.Sprintf("group=%s scope=%s/%s/%s ttl=%s accepted=%d refreshed=%d rejected=%d list_sha256=%s actor=%s reason=%q",
		group, scope.Service, scope.Transport, joinPorts(scope.Ports), ttl, len(result.Accepted), len(result.Refreshed), len(result.Rejected), listSHA256, actor, reason), now)
}

// ManualBans lists the group's active bans, oldest first.
func (s *DB) ManualBans(group string, now time.Time) ([]ManualBan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.manualBans(group, now)
}

func (s *DB) manualBans(group string, now time.Time) ([]ManualBan, error) {
	stmt, err := s.prepare("SELECT id,source,service,transport,ports,created_at,expires_at,actor,reason FROM manual_bans WHERE group_id=? AND removed_at='' AND expires_at>? ORDER BY id",
		[]string{group, instant(now)})
	if err != nil {
		return nil, err
	}
	defer C.sqlite3_finalize(stmt)
	out := []ManualBan{}
	for {
		rc := C.sqlite3_step(stmt)
		if rc == C.SQLITE_DONE {
			return out, nil
		}
		if rc != C.SQLITE_ROW {
			return nil, fmt.Errorf("sqlite manual bans: %s", C.GoString(C.sqlite3_errmsg(s.db)))
		}
		col := func(i int) string {
			p := C.sqlite3_column_text(stmt, C.int(i))
			if p == nil {
				return ""
			}
			return C.GoString((*C.char)(unsafe.Pointer(p)))
		}
		b := ManualBan{Group: group, Source: col(1), Scope: BanScope{Service: col(2), Transport: protocol.Transport(col(3))}, Actor: col(7), Reason: col(8)}
		if b.ID, err = strconv.ParseUint(col(0), 10, 64); err != nil {
			return nil, err
		}
		for _, p := range strings.Split(col(4), ",") {
			n, err := strconv.ParseUint(p, 10, 16)
			if err != nil {
				return nil, err
			}
			b.Scope.Ports = append(b.Scope.Ports, uint16(n))
		}
		if b.CreatedAt, err = time.Parse(time.RFC3339Nano, col(5)); err != nil {
			return nil, err
		}
		if b.ExpiresAt, err = time.Parse(time.RFC3339Nano, col(6)); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
}

// manualSets turns active bans into one set per scope and expiry. Expiries
// are clamped to the snapshot's, so a lost controller lets bans lapse, and a
// ban ending sooner is rounded DOWN to a 30 s bucket: never enforced past its
// TTL, and at most maxExpiryBuckets sets per scope.
func (s *DB) manualSets(group string, now, snapshotExpires time.Time) ([]protocol.DecisionSet, error) {
	bans, err := s.manualBans(group, now)
	if err != nil {
		return nil, err
	}
	index := map[string]int{}
	out := []protocol.DecisionSet{}
	for _, b := range bans {
		expires := snapshotExpires
		if b.ExpiresAt.Before(snapshotExpires) {
			expires = b.ExpiresAt.Truncate(expiryBucket)
		}
		if !expires.After(now) {
			continue // ends within the bucket; lapses now rather than late
		}
		k := b.Scope.Service + "/" + string(b.Scope.Transport) + "/" + joinPorts(b.Scope.Ports) + "/" + instant(expires)
		i, ok := index[k]
		if !ok {
			sum := sha256.Sum256([]byte(k))
			i = len(out)
			index[k] = i
			out = append(out, protocol.DecisionSet{ID: manualIDPrefix + hex.EncodeToString(sum[:8]), Action: protocol.ActionDrop,
				Service: b.Scope.Service, Transport: b.Scope.Transport, DestinationPorts: b.Scope.Ports, ExpiresAt: expires.UTC(), ReasonCode: ManualBanReason})
		}
		out[i].Sources = append(out[i].Sources, b.Source)
	}
	return out, nil
}

// ManualBanStats returns active bans per group and the per-entry rejection
// totals of all ban requests, for the controller's metrics.
func (s *DB) ManualBanStats(now time.Time) (active map[string]int, rejected map[string]int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	active, rejected = map[string]int{}, map[string]int{}
	read := func(query string, into map[string]int, args ...string) error {
		stmt, err := s.prepare(query, args)
		if err != nil {
			return err
		}
		defer C.sqlite3_finalize(stmt)
		for {
			rc := C.sqlite3_step(stmt)
			if rc == C.SQLITE_DONE {
				return nil
			}
			if rc != C.SQLITE_ROW {
				return fmt.Errorf("sqlite manual ban stats: %s", C.GoString(C.sqlite3_errmsg(s.db)))
			}
			into[C.GoString((*C.char)(unsafe.Pointer(C.sqlite3_column_text(stmt, 0))))] = int(C.sqlite3_column_int64(stmt, 1))
		}
	}
	if err := read("SELECT group_id,COUNT(*) FROM manual_bans WHERE removed_at='' AND expires_at>? GROUP BY group_id", active, instant(now)); err != nil {
		return nil, nil, err
	}
	if err := read("SELECT reason,total FROM manual_ban_rejections", rejected); err != nil {
		return nil, nil, err
	}
	return active, rejected, nil
}

// invalidateGroup expires cached snapshots so the next poll re-signs them.
func (s *DB) invalidateGroup(group string, now time.Time) error {
	_, err := s.exec("UPDATE snapshots SET expires_at=? WHERE group_id=? AND expires_at>?", instant(now), group, instant(now))
	return err
}

// dropNeverBannedManual ends active bans that a new never-ban list covers.
// Runs inside the never-ban update transaction.
func (s *DB) dropNeverBannedManual(list protocol.NeverBanList, now time.Time) error {
	stmt, err := s.prepare("SELECT id,group_id,source FROM manual_bans WHERE removed_at='' AND expires_at>?", []string{instant(now)})
	if err != nil {
		return err
	}
	type hit struct{ id, group string }
	var hits []hit
	for {
		rc := C.sqlite3_step(stmt)
		if rc == C.SQLITE_DONE {
			break
		}
		if rc != C.SQLITE_ROW {
			C.sqlite3_finalize(stmt)
			return fmt.Errorf("sqlite manual bans: %s", C.GoString(C.sqlite3_errmsg(s.db)))
		}
		id := C.GoString((*C.char)(unsafe.Pointer(C.sqlite3_column_text(stmt, 0))))
		group := C.GoString((*C.char)(unsafe.Pointer(C.sqlite3_column_text(stmt, 1))))
		source, err := netip.ParsePrefix(C.GoString((*C.char)(unsafe.Pointer(C.sqlite3_column_text(stmt, 2)))))
		if err != nil || protocol.CheckNeverBanSource(list, source, now) != nil {
			hits = append(hits, hit{id, group})
		}
	}
	C.sqlite3_finalize(stmt)
	for _, h := range hits {
		if _, err := s.exec("UPDATE manual_bans SET removed_at=? WHERE id=?", instant(now), h.id); err != nil {
			return err
		}
		if _, err := s.exec("INSERT INTO audit(received_at,kind,node_id,detail) VALUES(?,?,?,?)", instant(now), "manual_ban_never_ban_removed", "", "group="+h.group+" ban="+h.id); err != nil {
			return err
		}
		if err := s.invalidateGroup(h.group, now); err != nil {
			return err
		}
	}
	return nil
}
