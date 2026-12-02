// Command fwspike measures firewalld ipset write rates against an atomic
// nftables set replace, to choose the bulk-ban backend for #44.
//
// Run ONLY on a disposable lab VM (Ubuntu 26.04 target) as root:
//
//	go build -o fwspike ./scripts/lab/fwspike && scp fwspike vm: && ssh vm sudo ./fwspike
//
// It creates and removes the permanent ipset "fgspike" (one firewalld reload
// each way) and the nft table "inet fgspike". Test sources come from the
// benchmarking range 198.18.0.0/15, so the drop rule hits no real traffic.
// Prints a Markdown table for docs/PERFORMANCE_RESULTS.md.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/maestroi/Fleetguard/internal/firewall/firewalld"
)

const (
	ipset = "fgspike"
	table = "fgspike"
)

func main() {
	sizes := flag.String("sizes", "1000,5000,20000", "entry counts to test (max 131072)")
	flag.Parse()
	if _, err := os.Stat("/etc/fleetguard/DISPOSABLE_LAB_VM"); err != nil {
		fatal("refusing: not a marked disposable lab VM (/etc/fleetguard/DISPOSABLE_LAB_VM)")
	}
	fmt.Printf("firewalld %s, %s, kernel %s\n\n", out("firewall-cmd", "--version"), osRelease(), out("uname", "-r"))

	run("firewall-cmd", "--permanent", "--new-ipset="+ipset, "--type=hash:net", "--option=family=inet", "--option=maxelem=262144")
	run("firewall-cmd", "--reload")
	defer func() {
		_ = exec.Command("nft", "delete", "table", "inet", table).Run()
		run("firewall-cmd", "--permanent", "--delete-ipset="+ipset)
		run("firewall-cmd", "--reload")
	}()
	client, err := firewalld.ConnectSystemBus()
	if err != nil {
		fatal(err.Error())
	}
	defer client.Close()
	ctx := context.Background()

	// hash:net must take both hosts and prefixes on this version.
	for _, e := range []string{"198.19.255.1", "198.19.254.0/24"} {
		must(client.AddEntry(ctx, ipset, e))
		must(client.RemoveEntry(ctx, ipset, e))
	}

	fmt.Println("| entries | firewalld addEntry | add/s | firewalld removeEntry | remove/s | nft atomic replace | nft re-replace |")
	fmt.Println("|---|---|---|---|---|---|---|")
	for _, field := range strings.Split(*sizes, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || n < 1 || n > 1<<17 {
			fatal("bad size " + field)
		}
		ips := sources(n)

		start := time.Now()
		for _, ip := range ips {
			must(client.AddEntry(ctx, ipset, ip))
		}
		add := time.Since(start)
		got, err := client.Entries(ctx, ipset)
		must(err)
		if len(got) != n {
			fatal(fmt.Sprintf("firewalld holds %d entries, want %d", len(got), n))
		}
		start = time.Now()
		for _, ip := range ips {
			must(client.RemoveEntry(ctx, ipset, ip))
		}
		remove := time.Since(start)

		nftFirst := nftReplace(ips)
		if c := nftCount(); c != n {
			fatal(fmt.Sprintf("nft set holds %d entries, want %d", c, n))
		}
		nftAgain := nftReplace(ips)
		fmt.Printf("| %d | %s | %.0f | %s | %.0f | %s | %s |\n", n, round(add), float64(n)/add.Seconds(), round(remove), float64(n)/remove.Seconds(), round(nftFirst), round(nftAgain))
	}

	// Does firewalld leave a foreign nft table alone?
	before := nftCount()
	run("firewall-cmd", "--reload")
	afterReload := nftCount()
	run("systemctl", "restart", "firewalld")
	afterRestart := nftCount()
	fmt.Printf("\nnft table inet %s entries: before=%d after-reload=%d after-restart=%d (equal = firewalld leaves it alone)\n", table, before, afterReload, afterRestart)
}

// sources returns n distinct hosts in 198.18.0.0/15.
func sources(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = netip.AddrFrom4([4]byte{198, 18 + byte(i>>16), byte(i >> 8), byte(i)}).String()
	}
	return out
}

// nftReplace swaps the whole set in one transaction, with kernel timeouts,
// behind a drop rule that runs before firewalld's filter chain.
func nftReplace(ips []string) time.Duration {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n set ban { type ipv4_addr; flags interval, timeout; }\n", table)
	fmt.Fprintf(&b, " chain input { type filter hook input priority filter - 10; policy accept; ip saddr @ban drop; }\n}\n")
	fmt.Fprintf(&b, "flush set inet %s ban\nadd element inet %s ban { ", table, table)
	for i, ip := range ips {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(ip + " timeout 1h")
	}
	b.WriteString(" }\n")
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(b.String())
	start := time.Now()
	if msg, err := cmd.CombinedOutput(); err != nil {
		fatal("nft -f: " + string(msg))
	}
	return time.Since(start)
}

func nftCount() int {
	raw, err := exec.Command("nft", "-j", "list", "set", "inet", table, "ban").Output()
	if err != nil {
		return -1 // table gone
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	must(json.Unmarshal(raw, &doc))
	for _, o := range doc.Nftables {
		if o.Set != nil {
			return len(o.Set.Elem)
		}
	}
	return 0
}

func round(d time.Duration) string { return d.Round(time.Millisecond).String() }

func out(name string, args ...string) string {
	b, _ := exec.Command(name, args...).Output()
	return strings.TrimSpace(string(b))
}

func osRelease() string {
	b, _ := os.ReadFile("/etc/os-release")
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return "unknown OS"
}

func run(name string, args ...string) {
	if msg, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		fatal(fmt.Sprintf("%s %v: %v: %s", name, args, err, msg))
	}
}

func must(err error) {
	if err != nil {
		fatal(err.Error())
	}
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "fwspike:", msg)
	os.Exit(1)
}
