// Package detect implements the detection techniques. Each technique is a
// Detector; providers select one via their `technique` field. Adding a SaaS
// means writing a YAML that points at an existing technique — no new code.
package detect

import (
	"context"
	"strings"

	"github.com/caioluders/saasmap/internal/dnsx"
	"github.com/caioluders/saasmap/internal/httpx"
	"github.com/caioluders/saasmap/internal/model"
)

// Target describes what is being scanned.
type Target struct {
	Domain   string   // e.g. acme.com
	Org      string   // org label, defaults to the domain's first label
	Wordlist []string // optional extra tenant candidates
	Mode     model.Mode
}

// Label returns the first DNS label of the domain (e.g. "acme" for acme.com).
func (t Target) Label() string {
	d := strings.TrimSpace(strings.ToLower(t.Domain))
	if i := strings.Index(d, "."); i > 0 {
		return d[:i]
	}
	return d
}

// Deps are the shared services detectors use.
type Deps struct {
	HTTP     *httpx.Client
	Resolver dnsx.Resolver
	CT       *CTCache // shared crt.sh results for the target domain
}

// Detector runs one technique against a provider.
type Detector interface {
	Technique() model.Technique
	Detect(ctx context.Context, p *model.Provider, t Target, d Deps) model.Finding
}

// Registry maps techniques to detectors.
func Registry() map[model.Technique]Detector {
	return map[model.Technique]Detector{
		model.TechniqueCT:        ctDetector{},
		model.TechniqueSubdomain: subdomainDetector{},
		model.TechniqueHTTPProbe: httpProbeDetector{},
		model.TechniqueDNS:       dnsDetector{},
	}
}

// expand substitutes {domain} {org} {tenant} {email} {label} in a template.
func expand(tmpl string, vars map[string]string) string {
	out := tmpl
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{"+k+"}", v)
	}
	return out
}

// baseVars builds the standard template variables for a target.
func baseVars(t Target) map[string]string {
	label := t.Label()
	org := t.Org
	if org == "" {
		org = label
	}
	return map[string]string{
		"domain": t.Domain,
		"label":  label,
		"org":    org,
		"email":  "admin@" + t.Domain,
	}
}

func newFinding(p *model.Provider, status model.Status) model.Finding {
	return model.Finding{
		Provider: p.Name,
		Category: p.Category,
		Status:   status,
		Evidence: map[string]string{},
	}
}

// link builds the canonical copyable URL for a detection. If the provider
// defines link_template it is expanded with the given vars; otherwise fallback
// is used (typically https://<discovered-host> or the probed URL).
func link(p *model.Provider, vars map[string]string, fallback string) string {
	if p.LinkTemplate != "" {
		return expand(p.LinkTemplate, vars)
	}
	return fallback
}
