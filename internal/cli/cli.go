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
  --silent              print only the found URLs, one per line (no table/spinner)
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
		silent       = fs.Bool("silent", false, "")
	)
	// The domain is the sole positional and may appear before, after, or between
	// flags. Go's flag package stops at the first operand, so separate operands
	// from flags ourselves (knowing which flags take a value) before parsing.
	flags, operands := splitOperands(args, scanValueFlags)
	if err := fs.Parse(flags); err != nil {
		return ExitUsage
	}
	operands = append(operands, fs.Args()...)
	if len(operands) != 1 {
		fmt.Fprintln(os.Stderr, "scan requires exactly one <domain>")
		return ExitUsage
	}
	domain := normalizeDomain(operands[0])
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

	// --silent suppresses the spinner and every message; only the found URLs
	// are printed (one per line) so output can be piped into other tools.
	if !*silent {
		sp := newSpinner(fmt.Sprintf("%s [%s]", domain, mode))
		opts.Progress = func(done, total int, f model.Finding) {
			sp.Update(done, total, f.Status == model.StatusDetected)
		}
		sp.Start()
		result := eng.Scan(ctx, opts)
		sp.Stop()
		output.Table(os.Stdout, result)
		if *verbose || *verboseV {
			printCTHosts(result)
		}
		if err := writeFiles(result, *jsonPath, *csvPath, false); err != nil {
			return ExitFatal
		}
		if result.DetectedCount() > 0 {
			return ExitDetected
		}
		return ExitNoFindings
	}

	result := eng.Scan(ctx, opts)
	output.Links(os.Stdout, result)
	if err := writeFiles(result, *jsonPath, *csvPath, true); err != nil {
		return ExitFatal
	}

	if result.DetectedCount() > 0 {
		return ExitDetected
	}
	return ExitNoFindings
}

// writeFiles emits the optional JSON/CSV outputs. When quiet, it does not print
// the "wrote <path>" confirmations to stderr.
func writeFiles(result model.ScanResult, jsonPath, csvPath string, quiet bool) error {
	if jsonPath != "" {
		if err := output.JSON(jsonPath, result); err != nil {
			fmt.Fprintf(os.Stderr, "writing json: %v\n", err)
			return err
		}
		if !quiet {
			fmt.Fprintf(os.Stderr, "wrote %s\n", jsonPath)
		}
	}
	if csvPath != "" {
		if err := output.CSV(csvPath, result); err != nil {
			fmt.Fprintf(os.Stderr, "writing csv: %v\n", err)
			return err
		}
		if !quiet {
			fmt.Fprintf(os.Stderr, "wrote %s\n", csvPath)
		}
	}
	return nil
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
	sort.Slice(providers, func(i, j int) bool { return providers[i].Name < providers[j].Name })
	fmt.Printf("%d providers loaded:\n\n", len(providers))
	for _, p := range providers {
		fmt.Printf("  %-22s %-11s %s\n", p.Name, p.Technique, mode(p.Mode))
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

// scanValueFlags lists the scan flags that consume the following token as a value.
var scanValueFlags = map[string]bool{
	"providers": true, "org": true, "wordlist": true, "concurrency": true,
	"timeout": true, "retries": true, "host-delay": true, "resolvers": true,
	"user-agent": true, "providers-dir": true, "json": true, "csv": true,
}

// splitOperands separates flag tokens (to hand to flag.Parse) from positional
// operands, so the domain can be placed anywhere on the command line.
func splitOperands(args []string, valueFlags map[string]bool) (flags, operands []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			operands = append(operands, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				continue // --flag=value carries its own value
			}
			if valueFlags[name] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		operands = append(operands, a)
	}
	return flags, operands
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
