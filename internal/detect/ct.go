package detect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/caioluders/saasmap/internal/httpx"
	"github.com/caioluders/saasmap/internal/model"
)

func ctSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// CTBaseURL is the crt.sh endpoint; overridable in tests.
var CTBaseURL = "https://crt.sh/"

// CTCache fetches crt.sh once per domain and shares the deduped hostname set
// across every ct-technique provider in a scan.
type CTCache struct {
	client *httpx.Client
	once   sync.Once
	hosts  []string
	err    error
	loaded bool
}

// NewCTCache creates a cache bound to an HTTP client.
func NewCTCache(client *httpx.Client) *CTCache {
	return &CTCache{client: client}
}

// Hosts returns the CT-discovered hostnames for the domain (fetched once).
func (c *CTCache) Hosts(ctx context.Context, domain string) ([]string, error) {
	c.once.Do(func() {
		c.hosts, c.err = c.fetch(ctx, domain)
		c.loaded = true
	})
	return c.hosts, c.err
}

// Cached returns hosts only if a CT fetch already happened (never triggers one).
// Used to populate scan output without paying for crt.sh when no ct provider ran.
func (c *CTCache) Cached() []string {
	if c.loaded && c.err == nil {
		return c.hosts
	}
	return nil
}

type ctEntry struct {
	NameValue string `json:"name_value"`
	CommonN   string `json:"common_name"`
}

func (c *CTCache) fetch(ctx context.Context, domain string) ([]string, error) {
	q := url.Values{}
	q.Set("q", "%."+domain)
	q.Set("output", "json")
	u := CTBaseURL
	if !strings.Contains(u, "?") {
		u += "?"
	} else {
		u += "&"
	}
	u += q.Encode()

	// crt.sh is frequently overloaded (502/503/504/429). Retry a few times with
	// growing backoff on top of the client's own transport-level retries.
	var resp *httpx.Response
	var err error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			if serr := ctSleep(ctx, time.Duration(attempt)*2*time.Second); serr != nil {
				return nil, serr
			}
		}
		// crt.sh JSON can be several MB for large orgs; allow up to 64 MiB.
		resp, err = c.client.DoMaxBody(ctx, "GET", u, map[string]string{"Accept": "application/json"}, "", 64*1024)
		if err != nil {
			continue
		}
		if resp.Status == 200 {
			break
		}
		err = fmt.Errorf("crt.sh returned status %d", resp.Status)
	}
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Status != 200 {
		return nil, fmt.Errorf("crt.sh unavailable")
	}
	var entries []ctEntry
	if err := json.Unmarshal(resp.Body, &entries); err != nil {
		return nil, fmt.Errorf("parsing crt.sh json: %w", err)
	}
	set := map[string]struct{}{}
	for _, e := range entries {
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.TrimSpace(strings.ToLower(name))
			name = strings.TrimPrefix(name, "*.")
			if name != "" {
				set[name] = struct{}{}
			}
		}
		if cn := strings.TrimSpace(strings.ToLower(e.CommonN)); cn != "" {
			set[strings.TrimPrefix(cn, "*.")] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}

type ctDetector struct{}

func (ctDetector) Technique() model.Technique { return model.TechniqueCT }

func (ctDetector) Detect(ctx context.Context, p *model.Provider, t Target, d Deps) model.Finding {
	f := newFinding(p, model.StatusNotDetected)
	if d.CT == nil {
		f.Status = model.StatusError
		f.Error = "CT cache unavailable"
		return f
	}
	hosts, err := d.CT.Hosts(ctx, t.Domain)
	if err != nil {
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}
	res := make([]*regexp.Regexp, 0, len(p.CTMatch))
	for _, pat := range p.CTMatch {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		res = append(res, re)
	}
	for _, h := range hosts {
		for _, re := range res {
			if re.MatchString(h) {
				f.Status = model.StatusDetected
				f.Evidence["ct_host"] = h
				f.Evidence["matched"] = re.String()
				vars := baseVars(t)
				vars["host"] = h
				f.Link = link(p, vars, "https://"+h)
				return f
			}
		}
	}
	return f
}
