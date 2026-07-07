// Package cli implements the saasmap command-line interface: `scan` and
// `providers`. It is intentionally dependency-free (stdlib flag) and returns
// process exit codes suitable for pipelines.
package cli

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/caioluders/saasmap/internal/dnsx"
	"github.com/caioluders/saasmap/internal/engine"
	"github.com/caioluders/saasmap/internal/model"
	"github.com/caioluders/saasmap/internal/output"
	"github.com/caioluders/saasmap/internal/provider"
)

// Exit codes.
const (
	ExitDetected   = 0 // scan found at least one provider
	ExitNoFindings = 1 // scan ran, nothing detected
	ExitUsage      = 2 // bad arguments
	ExitFatal      = 3 // load/config failure
)

const usage = `saasmap — third-party SaaS/tenant enumeration from a domain

Usage:
  saasmap scan <domain> [flags]
  saasmap providers [--providers-dir DIR]

Scan flags:
  --passive             CT logs + DNS + public discovery endpoints (default)
  --active              also do subdomain brute forcing and active HTTP probes
  --providers a,b,c     only run these providers (default: all applicable)
  --org NAME            org name hint for tenant candidates (default: domain label)
  --wordlist PATH       extra tenant candidates, one per line
  --concurrency N       max concurrent operations (default 50)
  --timeout N           per-request timeout seconds (default 10)
  --retries N           retries per request (default 2)
  --host-delay MS       min milliseconds between requests to the same host (default 0)
  --resolvers a,b       DNS resolvers ip:port (default 1.1.1.1,8.8.8.8,9.9.9.9)
  --user-agent S        custom User-Agent
  --providers-dir DIR   load extra provider YAMLs from DIR (override embedded)
  --json PATH           write JSON results to PATH
  --csv PATH            write CSV results to PATH
  -v, --verbose         also print CT-discovered hostnames

Exit codes: 0 detected, 1 nothing found, 2 usage error, 3 fatal.
`

// Run executes the CLI and returns a process exit code.
func Run(args []string) int {
	if len(args) < 1 {
		fmt.Fprint(os.Stderr, usage)
		return ExitUsage
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:])
	case "providers":
		return runProviders(args[1:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return ExitDetected
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[0], usage)
		return ExitUsage
	}
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		passive      = fs.Bool("passive", false, "")
		active       = fs.Bool("active", false, "")
		providersCSV = fs.String("providers", "", "")
		org          = fs.String("org", "", "")
		wordlistPath = fs.String("wordlist", "", "")
		concurrency  = fs.Int("concurrency", 50, "")
		timeoutSec   = fs.Int("timeout", 10, "")
		retries      = fs.Int("retries", 2, "")
		hostDelayMS  = fs.Int("host-delay", 0, "")
		resolversCSV = fs.String("resolvers", "", "")
		userAgent    = fs.String("user-agent", "", "")
		providersDir = fs.String("providers-dir", "", "")
		jsonPath     = fs.String("json", "", "")
		csvPath      = fs.String("csv", "", "")
		verbose      = fs.Bool("verbose", false, "")
		verboseV     = fs.Bool("v", false, "")
	)
	// The domain is the sole positional and conventionally comes first
	// (`scan acme.com --active`). Go's flag package stops at the first
	// operand, so peel a leading non-flag token off before parsing.
	var leadDomain string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadDomain = args[0]
		args = args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	rest := fs.Args()
	if leadDomain != "" {
		rest = append([]string{leadDomain}, rest...)
	}
	if len(rest) != 1 {
		fmt.Fprintln(os.Stderr, "scan requires exactly one <domain>")
		return ExitUsage
	}
	domain := normalizeDomain(rest[0])
	if domain == "" {
		fmt.Fprintln(os.Stderr, "invalid domain")
		return ExitUsage
	}
	if *passive && *active {
		fmt.Fprintln(os.Stderr, "choose either --passive or --active, not both")
		return ExitUsage
	}
	mode := model.ModePassive
	if *active {
		mode = model.ModeActive
	}

	providers, err := provider.Load(*providersDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loading providers: %v\n", err)
		return ExitFatal
	}

	var wordlist []string
	if *wordlistPath != "" {
		wordlist, err = readWordlist(*wordlistPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "reading wordlist: %v\n", err)
			return ExitFatal
		}
	}

	eng := engine.New(providers)
	opts := engine.Options{
		Domain:      domain,
		Org:         *org,
		Mode:        mode,
		Only:        splitCSV(*providersCSV),
		Wordlist:    wordlist,
		Concurrency: *concurrency,
		Timeout:     time.Duration(*timeoutSec) * time.Second,
		Retries:     *retries,
		UserAgent:   *userAgent,
		Resolvers:   resolverList(*resolversCSV),
		HostDelay:   time.Duration(*hostDelayMS) * time.Millisecond,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	result := eng.Scan(ctx, opts)

	output.Table(os.Stdout, result)
	if *verbose || *verboseV {
		printCTHosts(result)
	}
	if *jsonPath != "" {
		if err := output.JSON(*jsonPath, result); err != nil {
			fmt.Fprintf(os.Stderr, "writing json: %v\n", err)
			return ExitFatal
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", *jsonPath)
	}
	if *csvPath != "" {
		if err := output.CSV(*csvPath, result); err != nil {
			fmt.Fprintf(os.Stderr, "writing csv: %v\n", err)
			return ExitFatal
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", *csvPath)
	}

	if result.DetectedCount() > 0 {
		return ExitDetected
	}
	return ExitNoFindings
}

func runProviders(args []string) int {
	fs := flag.NewFlagSet("providers", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	providersDir := fs.String("providers-dir", "", "")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	providers, err := provider.Load(*providersDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loading providers: %v\n", err)
		return ExitFatal
	}
	sort.Slice(providers, func(i, j int) bool {
		if providers[i].Category != providers[j].Category {
			return providers[i].Category < providers[j].Category
		}
		return providers[i].Name < providers[j].Name
	})
	fmt.Printf("%d providers loaded:\n\n", len(providers))
	for _, p := range providers {
		fmt.Printf("  %-20s %-16s %-11s %s\n", p.Name, p.Category, p.Technique, mode(p.Mode))
	}
	return ExitDetected
}

func mode(m model.Mode) string {
	if m == model.ModeActive {
		return "[active]"
	}
	return "[passive]"
}

func printCTHosts(r model.ScanResult) {
	if len(r.CTHosts) == 0 {
		fmt.Println("CT hosts: none")
		return
	}
	fmt.Printf("CT-discovered hostnames (%d):\n", len(r.CTHosts))
	for _, h := range r.CTHosts {
		fmt.Printf("  %s\n", h)
	}
	fmt.Println()
}

func normalizeDomain(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	if i := strings.IndexAny(s, "/:"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" || !strings.Contains(s, ".") {
		return ""
	}
	return s
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func resolverList(s string) []string {
	list := splitCSV(s)
	if len(list) == 0 {
		return dnsx.DefaultResolvers
	}
	out := make([]string, 0, len(list))
	for _, r := range list {
		if !strings.Contains(r, ":") {
			r += ":53"
		}
		out = append(out, r)
	}
	return out
}

func readWordlist(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}
