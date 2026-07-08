package detect

import (
	"context"
	"strings"

	"github.com/caioluders/saasmap/internal/model"
)

type subdomainDetector struct{}

func (subdomainDetector) Technique() model.Technique { return model.TechniqueSubdomain }

// Detect generates tenant candidates and confirms them by DNS resolution or an
// HTTP probe. This is an active technique (brute-forcing tenant names).
func (subdomainDetector) Detect(ctx context.Context, p *model.Provider, t Target, d Deps) model.Finding {
	f := newFinding(p, model.StatusNotDetected)
	candidates := tenantCandidates(p, t)
	for _, tenant := range candidates {
		host := expand(p.SubdomainTemplate, map[string]string{"tenant": tenant})
		select {
		case <-ctx.Done():
			f.Status = model.StatusError
			f.Error = ctx.Err().Error()
			return f
		default:
		}
		ok, evidence := confirm(ctx, p, host, d)
		if ok {
			f.Status = model.StatusDetected
			f.Evidence["tenant"] = tenant
			f.Evidence["host"] = host
			for k, v := range evidence {
				f.Evidence[k] = v
			}
			vars := baseVars(t)
			vars["tenant"] = tenant
			vars["host"] = host
			f.Link = link(p, vars, "https://"+host)
			return f
		}
	}
	return f
}

func confirm(ctx context.Context, p *model.Provider, host string, d Deps) (bool, map[string]string) {
	if p.Resolve == "http" {
		path := p.ProbePath
		if path == "" {
			path = "/"
		}
		url := "https://" + host + path
		resp, err := d.HTTP.Do(ctx, "GET", url, nil, "")
		if err != nil {
			return false, nil
		}
		return evalSignals(resp, p.SuccessSignals)
	}
	// dns
	addrs, err := d.Resolver.LookupHost(ctx, host)
	if err != nil || len(addrs) == 0 {
		return false, nil
	}
	return true, map[string]string{"resolved": addrs[0]}
}

// tenantCandidates builds the deduped, ordered list of tenant names to try.
func tenantCandidates(p *model.Provider, t Target) []string {
	sources := p.TenantSources
	if len(sources) == 0 {
		sources = []string{"domain_label", "org_name"}
	}
	seen := map[string]struct{}{}
	var out []string
	add := func(vals ...string) {
		for _, v := range vals {
			v = strings.TrimSpace(strings.ToLower(v))
			if v == "" {
				continue
			}
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	label := t.Label()
	org := t.Org
	if org == "" {
		org = label
	}
	for _, src := range sources {
		switch src {
		case "domain_label":
			add(label)
		case "org_name":
			add(sanitize(org))
			add(org)
		case "wordlist":
			add(t.Wordlist...)
		}
	}
	return out
}

// sanitize keeps DNS-label-safe characters from an org name.
func sanitize(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-':
			b.WriteRune(r)
		case r == ' ' || r == '_':
			// drop spaces to form a compact label
		}
	}
	return b.String()
}
