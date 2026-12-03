package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/maestroi/Fleetguard/internal/controller/auth"
	"github.com/maestroi/Fleetguard/internal/controller/store"
	"github.com/maestroi/Fleetguard/pkg/protocol"
)

// maxBanInput bounds one request; the store still caps active bans per group.
const maxBanInput = 10_000

// nonPublic ranges are never banned: "this network", CGNAT/Tailscale,
// loopback, link-local, multicast and reserved (including broadcast).
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
}

// rfc1918 is admitted only with -allow-private (labs).
var rfc1918 = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}

// runBan handles `ban`, `unban` and `bans` as local operator commands, like
// never-ban. Entries are IPs, @file or @- (stdin); one entry per line in files.
func runBan(command string, args []string, stdin io.Reader, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	configPath := flags.String("config", "", "controller server JSON")
	group := flags.String("group", "", "service group whose nodes all receive the ban")
	service := flags.String("service", "", "service scope (ban only; must be in the group's registry services)")
	transport := flags.String("transport", "tcp", "tcp|udp (ban only)")
	portList := flags.String("ports", "", "comma-separated destination ports (ban only)")
	ttl := flags.Duration("ttl", time.Hour, "ban lifetime, 1m-24h (ban only)")
	reason := flags.String("reason", "", "operator reason, audited (ban/unban)")
	allowPrivate := flags.Bool("allow-private", false, "accept RFC 1918 sources (lab only)")
	allowPrefix := flags.Bool("allow-prefix", false, fmt.Sprintf("accept IPv4 prefixes /%d-/31 (agents need the nftables backend)", protocol.MinPrefixBits))
	all := flags.Bool("all", false, "unban every active ban in the group")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *configPath == "" || *group == "" {
		return errors.New("-config and -group are required")
	}
	cfg, err := auth.LoadServer(*configPath)
	if err != nil {
		return err
	}
	registry, err := auth.LoadRegistry(cfg.RegistryFile)
	if err != nil {
		return err
	}
	g, ok := registry.Groups[*group]
	if !ok {
		return fmt.Errorf("unknown group %q", *group)
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	now := time.Now().UTC()
	if command == "bans" {
		if flags.NArg() != 0 {
			return errors.New("bans takes no entries")
		}
		db, err := store.OpenReadOnly(cfg.DatabaseFile)
		if err != nil {
			return err
		}
		defer db.Close()
		bans, err := db.ManualBans(*group, now)
		if err != nil {
			return err
		}
		return enc.Encode(bans)
	}
	if *reason == "" {
		return errors.New("-reason is required")
	}
	entries, err := readEntries(flags.Args(), stdin)
	if err != nil {
		return err
	}
	controller := netip.Addr{}
	if listener, err := netip.ParseAddrPort(cfg.Listen); err == nil {
		controller = listener.Addr()
	}
	// Unbanning can never block anyone, so it takes any entry that could
	// have been banned, whatever -allow-private/-allow-prefix say.
	unban := command == "unban"
	sources, rejected := parseSources(entries, *allowPrivate || unban, *allowPrefix || unban, controller)
	actor := "uid:" + strconv.Itoa(os.Getuid())
	db, err := store.Open(cfg.DatabaseFile)
	if err != nil {
		return err
	}
	defer db.Close()

	if command == "unban" {
		if *all == (len(entries) > 0) {
			return errors.New("unban needs either entries or -all")
		}
		if !*all && len(sources) == 0 {
			// Never let a list of typos fall through to "remove everything".
			return fmt.Errorf("no valid entries; refusing to unban: %v", rejected)
		}
		removed, err := db.RemoveManualBans(*group, sources, *all, actor, *reason, now)
		if err != nil {
			return err
		}
		return enc.Encode(struct {
			Removed  []string          `json:"removed"`
			Rejected map[string]string `json:"rejected"`
		}{removed, rejected})
	}

	if !slices.Contains(g.Services, *service) {
		return fmt.Errorf("service %q is not in group %q's registry services %v", *service, *group, g.Services)
	}
	ports, err := parsePorts(*portList)
	if err != nil {
		return err
	}
	scope := store.BanScope{Service: *service, Transport: protocol.Transport(*transport), Ports: ports}
	keys, err := neverBanKeys(cfg)
	if err != nil {
		return err
	}
	result, err := db.AddManualBans(*group, scope, sources, *ttl, actor, *reason, keys, now)
	if err != nil {
		return err
	}
	for k, v := range rejected {
		result.Rejected[k] = v
	}
	if err := db.AuditManualBan(*group, scope, result, listHash(sources), actor, *reason, *ttl, now); err != nil {
		return err
	}
	if err := enc.Encode(result); err != nil {
		return err
	}
	if len(result.Accepted)+len(result.Refreshed) == 0 {
		return errors.New("no entries were banned")
	}
	return nil
}

// readEntries expands @file and @- arguments. Blank lines and # comments are
// skipped; a trailing "# comment" on a line is dropped too.
func readEntries(args []string, stdin io.Reader) ([]string, error) {
	var out []string
	add := func(s string) error {
		if i := strings.IndexByte(s, '#'); i >= 0 {
			s = s[:i]
		}
		if s = strings.TrimSpace(s); s == "" {
			return nil
		}
		if len(out) >= maxBanInput {
			return fmt.Errorf("more than %d entries", maxBanInput)
		}
		out = append(out, s)
		return nil
	}
	for _, arg := range args {
		if !strings.HasPrefix(arg, "@") {
			if err := add(arg); err != nil {
				return nil, err
			}
			continue
		}
		var r io.Reader = stdin
		if arg != "@-" {
			f, err := os.Open(arg[1:])
			if err != nil {
				return nil, err
			}
			defer f.Close()
			r = f
		}
		scanner := bufio.NewScanner(io.LimitReader(r, 4<<20))
		for scanner.Scan() {
			if err := add(scanner.Text()); err != nil {
				return nil, err
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func isAddr(s string) bool {
	_, err := netip.ParseAddr(strings.TrimSpace(s))
	return err == nil
}

func overlapsAny(p netip.Prefix, list []netip.Prefix) bool {
	for _, q := range list {
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

// parseSources accepts public IPv4 hosts (bare or /32) and, with
// allowPrefix, canonical prefixes of protocol.MinPrefixBits or longer. Every
// other entry is rejected individually with a reason.
func parseSources(entries []string, allowPrivate, allowPrefix bool, controller netip.Addr) ([]netip.Prefix, map[string]string) {
	var out []netip.Prefix
	rejected := map[string]string{}
	seen := map[netip.Prefix]bool{}
	for _, e := range entries {
		if lo, hi, ok := strings.Cut(e, "-"); ok && isAddr(lo) && isAddr(hi) {
			rejected[e] = "range_unsupported"
			continue
		}
		var p netip.Prefix
		if parsed, err := netip.ParsePrefix(e); err == nil {
			p = parsed
		} else if a, err := netip.ParseAddr(e); err == nil {
			p = netip.PrefixFrom(a, a.BitLen())
		} else {
			rejected[e] = "not_an_ip"
			continue
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		switch {
		case !p.Addr().Is4():
			rejected[e] = "ipv6_unsupported"
		case p.Bits() < 32 && !allowPrefix:
			rejected[e] = "prefix_unsupported"
		case p.Bits() < protocol.MinPrefixBits:
			rejected[e] = "prefix_too_broad"
		case p != p.Masked():
			rejected[e] = "prefix_not_canonical" // 203.0.113.7/24: ambiguous intent
		case controller.IsValid() && p.Contains(controller.Unmap()):
			rejected[e] = "controller_address"
		case overlapsAny(p, nonPublic) || (!allowPrivate && overlapsAny(p, rfc1918)):
			rejected[e] = "non_public"
		default:
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out, rejected
}

func parsePorts(list string) ([]uint16, error) {
	var ports []uint16
	for _, item := range strings.Split(list, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(item), 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("invalid -ports %q", list)
		}
		ports = append(ports, uint16(n))
	}
	return ports, nil
}

// listHash identifies the exact source list in the audit log.
func listHash(sources []netip.Prefix) string {
	s := make([]string, len(sources))
	for i, p := range sources {
		s[i] = p.String()
	}
	slices.Sort(s)
	sum := sha256.Sum256([]byte(strings.Join(s, "\n")))
	return hex.EncodeToString(sum[:])
}

// neverBanKeys returns the configured fleet-protection anchor, or nil.
func neverBanKeys(cfg auth.ServerConfig) (map[string]ed25519.PublicKey, error) {
	if cfg.NeverBanKeyID == "" {
		return nil, nil
	}
	pub, err := auth.LoadNeverBanPublicKey(cfg.NeverBanPublicKeyFile)
	if err != nil {
		return nil, err
	}
	return map[string]ed25519.PublicKey{cfg.NeverBanKeyID: pub}, nil
}
