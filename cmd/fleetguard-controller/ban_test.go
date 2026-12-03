package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSourcesRejectsPerEntry(t *testing.T) {
	controller := netip.MustParseAddr("203.0.113.1")
	got, rejected := parseSources([]string{
		"203.0.113.7", "203.0.113.7/32", "::ffff:203.0.113.9", // accepted, deduped, unmapped
		"203.0.113.0/24", "203.0.113.1-203.0.113.5", "2001:db8::1", "nope", "not-an-ip", "::ffff:203.0.113.1",
		"10.0.0.1", "100.100.1.1", "127.0.0.1", "169.254.1.1", "224.0.0.1", "255.255.255.255", "0.0.0.0",
		"203.0.113.1",
	}, false, false, controller)
	if len(got) != 2 || got[0].String() != "203.0.113.7/32" || got[1].String() != "203.0.113.9/32" {
		t.Fatalf("accepted %v", got)
	}
	want := map[string]string{
		"203.0.113.0/24": "prefix_unsupported", "203.0.113.1-203.0.113.5": "range_unsupported",
		"2001:db8::1": "ipv6_unsupported", "nope": "not_an_ip", "not-an-ip": "not_an_ip", "::ffff:203.0.113.1": "controller_address", "10.0.0.1": "non_public",
		"100.100.1.1": "non_public", "127.0.0.1": "non_public", "169.254.1.1": "non_public",
		"224.0.0.1": "non_public", "255.255.255.255": "non_public", "0.0.0.0": "non_public",
		"203.0.113.1": "controller_address",
	}
	for k, v := range want {
		if rejected[k] != v {
			t.Errorf("%s: got %q want %q", k, rejected[k], v)
		}
	}
	if got, _ := parseSources([]string{"10.0.0.1"}, true, false, controller); len(got) != 1 {
		t.Fatal("-allow-private did not accept RFC 1918")
	}
	// -allow-prefix: canonical /16-/31 prefixes, still never overlapping
	// non-public ranges or the controller.
	got, rejected = parseSources([]string{"198.51.100.0/24", "198.51.0.0/16", "198.50.0.0/15", "198.51.100.7/24",
		"203.0.113.0/24", "100.64.0.0/16", "172.16.0.0/16", "::ffff:198.18.0.0/112"}, false, true, controller)
	if len(got) != 3 || got[0].String() != "198.51.100.0/24" || got[1].String() != "198.51.0.0/16" || got[2].String() != "198.18.0.0/16" {
		t.Fatalf("prefixes accepted %v", got)
	}
	for k, v := range map[string]string{"198.50.0.0/15": "prefix_too_broad", "198.51.100.7/24": "prefix_not_canonical",
		"203.0.113.0/24": "controller_address", "100.64.0.0/16": "non_public", "172.16.0.0/16": "non_public"} {
		if rejected[k] != v {
			t.Errorf("%s: got %q want %q", k, rejected[k], v)
		}
	}
}

func TestReadEntriesFromStdinWithComments(t *testing.T) {
	got, err := readEntries([]string{"198.51.100.1", "@-"}, strings.NewReader("# incident list\n203.0.113.7  # scanner\n\n203.0.113.8\n"))
	if err != nil || strings.Join(got, ",") != "198.51.100.1,203.0.113.7,203.0.113.8" {
		t.Fatal(got, err)
	}
}

// Lab regression (#44): a private source banned with -allow-private must be
// removable by a plain unban; unban never filters what could have been banned.
func TestUnbanTakesWhatBanAccepted(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	registry := write("registry.json", `{"groups":{"lab-ssh":{"services":["ssh"]}},"nodes":[{"node_id":"lab-node-a","token_sha256":"`+strings.Repeat("ab", 32)+`","groups":["lab-ssh"]}]}`)
	config := write("server.json", `{"mode":"observe","listen":"172.29.50.10:9443","tls_cert_file":"unused","tls_key_file":"unused","registry_file":"`+registry+
		`","database_file":"`+filepath.Join(dir, "private", "c.sqlite")+`","signing_key_file":"unused","signing_key_id":"policy"}`)
	list := write("list.txt", "172.29.50.13\n198.19.0.0/16\n")
	var out bytes.Buffer
	if err := runBan("ban", []string{"-config", config, "-group", "lab-ssh", "-service", "ssh", "-ports", "22", "-reason", "INC", "-allow-private", "-allow-prefix", "@" + list}, nil, &out); err != nil {
		t.Fatal(err, out.String())
	}
	out.Reset()
	if err := runBan("unban", []string{"-config", config, "-group", "lab-ssh", "-reason", "over", "@" + list}, nil, &out); err != nil {
		t.Fatal(err, out.String())
	}
	var res struct{ Removed []string }
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || len(res.Removed) != 2 {
		t.Fatalf("unban removed %v (%s) %v", res.Removed, out.String(), err)
	}
}
