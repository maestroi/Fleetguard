package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/maestroi/Fleetguard/internal/agent"
	"github.com/maestroi/Fleetguard/internal/exposure"
	"github.com/maestroi/Fleetguard/internal/lab"

	"github.com/maestroi/Fleetguard/internal/buildinfo"
	"github.com/maestroi/Fleetguard/internal/config"
	"github.com/maestroi/Fleetguard/internal/safety"
)

func usage() {
	fmt.Fprintln(os.Stderr, "usage: fleetguardctl version | check-config -kind agent|controller -config FILE | simulate [-a FILE] [-b FILE] [-at RFC3339] | check-safety -config FILE | status|decisions|inspect [IP] -runtime-config FILE | emergency-disable [-state-dir DIR] [-runtime-config FILE] | cleanup-owned -runtime-config FILE | audit-exposure -config FILE (-observed FILE|-live) [-watch] [-interval 5s] [-grace 2s] | simulate-node -config FILE -profile NAME [-expose tcp/N,...] [-down udp/N,...] | hash-token (stdin) | generate-signing-key -private FILE -public FILE")
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "status", "decisions", "inspect":
		command := os.Args[1]
		arguments := os.Args[2:]
		ip := ""
		if command == "inspect" && len(arguments) > 0 && !strings.HasPrefix(arguments[0], "-") {
			ip = arguments[0]
			arguments = arguments[1:]
		}
		flags := flag.NewFlagSet(command, flag.ExitOnError)
		cfgPath := flags.String("runtime-config", "", "absolute path to installed agent runtime config")
		flags.Parse(arguments)
		if *cfgPath == "" {
			usage()
			os.Exit(2)
		}
		if command == "inspect" {
			if flags.NArg() == 1 && ip == "" {
				ip = flags.Arg(0)
			}
			if ip == "" || (len(flags.Args()) > 0 && (flags.Arg(0) != ip || len(flags.Args()) > 1)) {
				usage()
				os.Exit(2)
			}
		} else if flags.NArg() != 0 {
			usage()
			os.Exit(2)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		report, err := agent.InspectRuntime(ctx, *cfgPath, ip, time.Now().UTC())
		if err != nil {
			fmt.Fprintln(os.Stderr, command+":", err)
			os.Exit(1)
		}
		switch command {
		case "status":
			result := map[string]any{
				"node_id": report.NodeID, "service_group": report.ServiceGroup,
				"mode": report.Mode, "revision": report.Revision, "signer_key_id": report.SignerKeyID,
				"acceptance": report.Acceptance, "enforcement": report.Enforcement,
				"kernel_verified": report.KernelVerified, "backend_readback_verified": report.ReadbackVerified, "backend_error": report.BackendError,
				"desired_count": len(report.SignedDesired), "accepted_count": len(report.AcceptedEffective),
				"backend_observed_count": len(report.BackendObserved), "simulated": report.Simulated,
				"emergency_disabled": report.EmergencyDisabled,
				"observed_at":        report.ObservedAt, "signed_expires_at": report.SignedExpiresAt,
			}
			err = json.NewEncoder(os.Stdout).Encode(result)
		default:
			err = json.NewEncoder(os.Stdout).Encode(report)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "audit-exposure":
		flags := flag.NewFlagSet("audit-exposure", flag.ExitOnError)
		configPath := flags.String("config", "", "local-only JSON profile assignment")
		observedPath := flags.String("observed", "", "read-only observed network fixture JSON")
		live := flags.Bool("live", false, "read local socket tables and firewalld D-Bus without modifying them")
		watch := flags.Bool("watch", false, "repeat live read-only scans; debounce firewalld D-Bus changes")
		interval := flags.Duration("interval", 5*time.Second, "socket scan fallback interval (1-60s)")
		grace := flags.Duration("grace", 2*time.Second, "minimum drift persistence before alert (0-5m)")
		flags.Parse(os.Args[2:])
		if flags.NArg() != 0 || *configPath == "" || (*observedPath != "") == *live || (*watch && !*live) {
			usage()
			os.Exit(2)
		}
		document, err := exposure.Load(*configPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "exposure config:", err)
			os.Exit(1)
		}
		effective, err := exposure.Compile(document, time.Now())
		if err != nil {
			fmt.Fprintln(os.Stderr, "exposure compile:", err)
			os.Exit(1)
		}
		if *watch {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			err = exposure.Watch(ctx, effective, *interval, *grace, exposure.ObserveLive, func(result exposure.WatchResult) error {
				if result.Trigger == "startup" || result.Trigger == "periodic_full" || len(result.Alerts) > 0 {
					return json.NewEncoder(os.Stdout).Encode(result)
				}
				return nil
			})
		} else {
			var observed exposure.Observed
			if *live {
				observed = exposure.ObserveLive(context.Background())
			} else {
				var data []byte
				data, err = os.ReadFile(*observedPath)
				if err == nil {
					err = exposure.ParseObserved(data, &observed)
				}
			}
			if err == nil {
				var report exposure.Report
				report, err = exposure.Evaluate(effective, observed)
				if err == nil {
					err = json.NewEncoder(os.Stdout).Encode(report)
				}
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "audit-exposure:", err)
			os.Exit(1)
		}
	case "simulate-node":
		// Offline: evaluate a simulated node for one role profile, with optional drift.
		flags := flag.NewFlagSet("simulate-node", flag.ExitOnError)
		configPath := flags.String("config", "", "exposure profile library JSON")
		name := flags.String("profile", "", "role profile to simulate")
		expose := flags.String("expose", "", "extra publicly reachable ports, e.g. tcp/8545,udp/9000")
		down := flags.String("down", "", "ports that probe blocked, e.g. tcp/30303")
		flags.Parse(os.Args[2:])
		if flags.NArg() != 0 || *configPath == "" || *name == "" {
			usage()
			os.Exit(2)
		}
		report, err := simulateNode(*configPath, *name, *expose, *down)
		if err == nil {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			err = enc.Encode(report)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "simulate-node:", err)
			os.Exit(1)
		}
	case "check-safety":
		flags := flag.NewFlagSet("check-safety", flag.ExitOnError)
		path := flags.String("config", "", "path to local safety JSON")
		flags.Parse(os.Args[2:])
		if flags.NArg() != 0 || *path == "" {
			usage()
			os.Exit(2)
		}
		data, err := os.ReadFile(*path)
		if err == nil {
			_, err = safety.Parse(data)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "invalid safety policy:", err)
			os.Exit(1)
		}
		fmt.Println("local safety policy syntax valid (this does not enable enforcement)")
	case "emergency-disable":
		flags := flag.NewFlagSet("emergency-disable", flag.ExitOnError)
		dir := flags.String("state-dir", "/var/lib/fleetguard", "persistent root-owned state directory")
		configured := flags.String("runtime-config", "", "optional privileged VM config for immediate D-Bus cleanup")
		flags.Parse(os.Args[2:])
		if flags.NArg() != 0 {
			usage()
			os.Exit(2)
		}
		// Latch first even when connecting to firewalld fails. The running
		// agent checks this file on each reconcile and removes owned rules.
		if err := safety.EmergencyDisable(context.Background(), *dir, nil); err != nil {
			fmt.Fprintln(os.Stderr, "emergency-disable:", err)
			os.Exit(1)
		}
		if *configured == "" {
			fmt.Println("emergency kill switch latched; running agent removes owned rules on next reconcile; use -runtime-config for immediate D-Bus cleanup")
			return
		}
		if err := safety.CheckRootOwnedFile(*configured); err != nil {
			fmt.Fprintln(os.Stderr, "emergency latch is set but configuration is unsafe:", err)
			os.Exit(1)
		}
		c, err := agent.LoadRuntimeConfig(*configured)
		if err != nil || c.Mode != "enforce" || c.StateDir != *dir {
			fmt.Fprintln(os.Stderr, "emergency latch set but privileged runtime config/state directory mismatch:", err)
			os.Exit(1)
		}
		policy, err := c.LoadPolicy()
		if err != nil {
			fmt.Fprintln(os.Stderr, "emergency latch set but local policy unavailable:", err)
			os.Exit(1)
		}
		backend, closeBackend, err := agent.BuildRealBackend(c, policy)
		if err != nil {
			fmt.Fprintln(os.Stderr, "emergency latch set but D-Bus backend unavailable:", err)
			os.Exit(1)
		}
		defer closeBackend()
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if err := backend.RemoveOwned(cleanup); err != nil {
			fmt.Fprintln(os.Stderr, "emergency latch set but removing owned rules failed:", err)
			os.Exit(1)
		}
		fmt.Println("emergency disabled; confirmed owned runtime IP-set entries and scoped rich rules removed")
	case "cleanup-owned":
		// Independent of the agent process: for systemd ExecStopPost= so a
		// watchdog-killed or crashed agent never leaves owned bans behind.
		flags := flag.NewFlagSet("cleanup-owned", flag.ExitOnError)
		configured := flags.String("runtime-config", "", "installed agent runtime config")
		flags.Parse(os.Args[2:])
		if flags.NArg() != 0 || *configured == "" {
			usage()
			os.Exit(2)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := agent.CleanupOwned(ctx, *configured); err != nil {
			fmt.Fprintln(os.Stderr, "cleanup-owned:", err)
			os.Exit(1)
		}
		fmt.Println("owned runtime firewall entries removed (or nothing to remove in observe mode)")
	case "hash-token":
		if len(os.Args) != 2 {
			usage()
			os.Exit(2)
		}
		token, err := io.ReadAll(io.LimitReader(os.Stdin, 258))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		value := strings.TrimSuffix(string(token), "\n")
		if len(value) < 32 || len(value) > 256 || strings.ContainsAny(value, "\r\n \t") {
			fmt.Fprintln(os.Stderr, "token must be 32-256 bytes without whitespace")
			os.Exit(2)
		}
		digest := sha256.Sum256([]byte(value))
		fmt.Println(hex.EncodeToString(digest[:]))
	case "generate-signing-key":
		flags := flag.NewFlagSet("generate-signing-key", flag.ExitOnError)
		private := flags.String("private", "", "output private Ed25519 key file (0600)")
		public := flags.String("public", "", "output public Ed25519 key file")
		flags.Parse(os.Args[2:])
		if flags.NArg() != 0 || *private == "" || *public == "" || *private == *public {
			usage()
			os.Exit(2)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err = os.MkdirAll(filepath.Dir(*private), 0700); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		f, err := os.OpenFile(*private, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_, err = f.WriteString(base64.StdEncoding.EncodeToString(priv) + "\n")
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pubFile, err := os.OpenFile(*public, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_, err = pubFile.WriteString(base64.StdEncoding.EncodeToString(pub) + "\n")
		if closeErr := pubFile.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("Ed25519 signing key pair generated; private key stays on controller")
	case "version":
		if len(os.Args) != 2 {
			usage()
			os.Exit(2)
		}
		fmt.Println(buildinfo.String("fleetguardctl"))
	case "simulate":
		flags := flag.NewFlagSet("simulate", flag.ExitOnError)
		aPath := flags.String("a", "examples/synthetic/node-a.json", "node A fixture")
		bPath := flags.String("b", "examples/synthetic/node-b.json", "node B fixture")
		atFlag := flags.String("at", "2026-11-21T12:00:00Z", "injected fixture clock (RFC3339)")
		flags.Parse(os.Args[2:])
		if flags.NArg() != 0 {
			usage()
			os.Exit(2)
		}
		at, err := time.Parse(time.RFC3339, *atFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "invalid -at:", err)
			os.Exit(2)
		}
		a, err := os.Open(*aPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "open node A:", err)
			os.Exit(1)
		}
		defer a.Close()
		b, err := os.Open(*bPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "open node B:", err)
			os.Exit(1)
		}
		defer b.Close()
		report, err := lab.RunDemo(a, b, at)
		if err != nil {
			fmt.Fprintln(os.Stderr, "simulation failed:", err)
			os.Exit(1)
		}
		if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "check-config":
		flags := flag.NewFlagSet("check-config", flag.ExitOnError)
		kind := flags.String("kind", "", "agent or controller")
		path := flags.String("config", "", "path to local JSON configuration")
		flags.Parse(os.Args[2:])
		if flags.NArg() != 0 {
			usage()
			os.Exit(2)
		}
		var err error
		switch *kind {
		case "agent":
			_, err = config.LoadAgent(*path)
		case "controller":
			_, err = config.LoadController(*path)
		default:
			fmt.Fprintln(os.Stderr, "-kind must be agent or controller")
			os.Exit(2)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "invalid config:", err)
			os.Exit(1)
		}
		fmt.Printf("%s config valid (observe-only bootstrap)\n", *kind)
	default:
		usage()
		os.Exit(2)
	}
}

func simulateNode(configPath, name, expose, down string) (exposure.Report, error) {
	document, err := exposure.Load(configPath)
	if err != nil {
		return exposure.Report{}, err
	}
	for _, p := range document.Profiles {
		if p.Name == name {
			document.Role, document.Assigned = p.Role, []string{p.Name}
			if p.Group != "" {
				document.Group = p.Group
			}
		}
	}
	if len(document.Assigned) != 1 || document.Assigned[0] != name {
		return exposure.Report{}, fmt.Errorf("profile %q not found", name)
	}
	now := time.Now().UTC()
	effective, err := exposure.Compile(document, now)
	if err != nil {
		return exposure.Report{}, err
	}
	exposed, err := exposure.ParsePorts(expose)
	if err != nil {
		return exposure.Report{}, err
	}
	blocked, err := exposure.ParsePorts(down)
	if err != nil {
		return exposure.Report{}, err
	}
	return exposure.Evaluate(effective, exposure.Simulate(effective, now, exposed, blocked))
}
