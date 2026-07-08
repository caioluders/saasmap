// Package engine orchestrates a scan: it filters providers by mode and name,
// wires shared dependencies, and runs every provider concurrently, isolating
// failures so one provider can never crash the run.
package engine

import (
	"context"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/caioluders/saasmap/internal/detect"
	"github.com/caioluders/saasmap/internal/dnsx"
	"github.com/caioluders/saasmap/internal/httpx"
	"github.com/caioluders/saasmap/internal/model"
	"github.com/caioluders/saasmap/internal/ratelimit"
)

// Options configures a scan.
type Options struct {
	Domain      string
	Org         string
	Mode        model.Mode
	Only        []string // provider names; empty = all
	Wordlist    []string
	Concurrency int
	Timeout     time.Duration
	Retries     int
	UserAgent   string
	Resolvers   []string
	HostDelay   time.Duration // per-host min interval

	// Progress, if set, is called once per provider as it finishes (in
	// completion order), with the running count, total, and the finding.
	Progress func(done, total int, f model.Finding)

	// Test seams (nil in normal use).
	Transport http.RoundTripper
	Resolver  dnsx.Resolver
}

// Engine holds loaded providers and runs scans.
type Engine struct {
	providers []*model.Provider
	detectors map[model.Technique]detect.Detector
}

// New builds an engine from a provider set.
func New(providers []*model.Provider) *Engine {
	return &Engine{providers: providers, detectors: detect.Registry()}
}

// Providers returns the loaded provider definitions.
func (e *Engine) Providers() []*model.Provider { return e.providers }

// Scan runs the configured providers against the target.
func (e *Engine) Scan(ctx context.Context, opts Options) model.ScanResult {
	if opts.Concurrency < 1 {
		opts.Concurrency = 50
	}
	if opts.Mode == "" {
		opts.Mode = model.ModePassive
	}
	limiter := ratelimit.New(opts.Concurrency, opts.HostDelay)
	httpClient := httpx.New(httpx.Config{
		Timeout:   opts.Timeout,
		Retries:   opts.Retries,
		UserAgent: opts.UserAgent,
		Limiter:   limiter,
		Transport: opts.Transport,
	})
	var resolver dnsx.Resolver
	if opts.Resolver != nil {
		resolver = opts.Resolver
	} else {
		resolver = dnsx.New(opts.Resolvers, opts.Timeout, limiter)
	}
	deps := detect.Deps{
		HTTP:     httpClient,
		Resolver: resolver,
		CT:       detect.NewCTCache(httpClient),
	}
	target := detect.Target{
		Domain:   opts.Domain,
		Org:      opts.Org,
		Wordlist: opts.Wordlist,
		Mode:     opts.Mode,
	}

	selected := e.selectProviders(opts.Only)
	result := model.ScanResult{
		Domain:    opts.Domain,
		Org:       opts.Org,
		Mode:      opts.Mode,
		Providers: len(selected),
	}

	total := len(selected)
	findings := make([]model.Finding, total)
	var pmu sync.Mutex
	completed := 0
	report := func(f model.Finding) {
		if opts.Progress == nil {
			return
		}
		pmu.Lock()
		completed++
		c := completed
		pmu.Unlock()
		opts.Progress(c, total, f)
	}

	var wg sync.WaitGroup
	for i, p := range selected {
		i, p := i, p
		// Providers requiring active mode are skipped in passive scans.
		if p.Mode == model.ModeActive && opts.Mode == model.ModePassive {
			findings[i] = model.Finding{
				Provider: p.Name, Category: p.Category,
				Status: model.StatusSkipped,
				Error:  "requires --active",
			}
			report(findings[i])
			continue
		}
		det, ok := e.detectors[p.Technique]
		if !ok {
			findings[i] = model.Finding{
				Provider: p.Name, Category: p.Category,
				Status: model.StatusError,
				Error:  "no detector for technique " + string(p.Technique),
			}
			report(findings[i])
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			findings[i] = safeDetect(ctx, det, p, target, deps)
			report(findings[i])
		}()
	}
	wg.Wait()

	result.Findings = findings
	// Only surface CT hosts if a ct-technique provider actually fetched them;
	// never trigger a crt.sh request just to fill the output.
	result.CTHosts = deps.CT.Cached()
	sort.SliceStable(result.Findings, func(i, j int) bool {
		return result.Findings[i].Provider < result.Findings[j].Provider
	})
	return result
}

// safeDetect runs a detector and converts panics into error findings.
func safeDetect(ctx context.Context, det detect.Detector, p *model.Provider, t detect.Target, d detect.Deps) (f model.Finding) {
	defer func() {
		if r := recover(); r != nil {
			f = model.Finding{
				Provider: p.Name, Category: p.Category,
				Status: model.StatusError,
				Error:  "panic during detection",
			}
		}
	}()
	return det.Detect(ctx, p, t, d)
}

func (e *Engine) selectProviders(only []string) []*model.Provider {
	if len(only) == 0 {
		return e.providers
	}
	want := map[string]bool{}
	for _, n := range only {
		want[n] = true
	}
	var out []*model.Provider
	for _, p := range e.providers {
		if want[p.Name] {
			out = append(out, p)
		}
	}
	return out
}
