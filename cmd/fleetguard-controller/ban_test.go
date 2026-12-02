package main

import (
	"net/netip"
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
	}, false, controller)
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
	if got, _ := parseSources([]string{"10.0.0.1"}, true, controller); len(got) != 1 {
		t.Fatal("-allow-private did not accept RFC 1918")
	}
}

func TestReadEntriesFromStdinWithComments(t *testing.T) {
	got, err := readEntries([]string{"198.51.100.1", "@-"}, strings.NewReader("# incident list\n203.0.113.7  # scanner\n\n203.0.113.8\n"))
	if err != nil || strings.Join(got, ",") != "198.51.100.1,203.0.113.7,203.0.113.8" {
		t.Fatal(got, err)
	}
}
