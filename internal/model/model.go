// Package model holds the core data types shared across saasmap: the provider
// definition schema (mirrors the YAML files) and the scan result types.
package model

// Technique identifies which detector runs a provider.
type Technique string

const (
	TechniqueCT        Technique = "ct"
	TechniqueSubdomain Technique = "subdomain"
	TechniqueHTTPProbe Technique = "http_probe"
	TechniqueDNS       Technique = "dns"
)

// Mode is the minimum scan intensity a provider requires.
type Mode string

const (
	ModePassive Mode = "passive"
	ModeActive  Mode = "active"
)

// Provider is the parsed representation of a providers/*.yaml file.
type Provider struct {
	Name        string    `yaml:"name"`
	DisplayName string    `yaml:"display_name"`
	Category    string    `yaml:"category"`
	Description string    `yaml:"description"`
	Mode        Mode      `yaml:"mode"`
	Technique   Technique `yaml:"technique"`

	// subdomain technique
	SubdomainTemplate string   `yaml:"subdomain_template"`
	TenantSources     []string `yaml:"tenant_sources"`
	Resolve           string   `yaml:"resolve"`    // "dns" | "http"
	ProbePath         string   `yaml:"probe_path"` // path used when resolve=http (default "/")

	// ct technique
	CTMatch []string `yaml:"ct_match"` // regexes matched against CT hostnames

	// http_probe technique
	Probe *Probe `yaml:"probe"`

	// dns technique
	DNS *DNSCheck `yaml:"dns"`

	SuccessSignals SuccessSignals `yaml:"success_signals"`
	EvidenceFields []string       `yaml:"evidence_fields"`
	// LinkTemplate, when set, is the canonical copyable URL for a detection,
	// expanded with {domain} {label} {org} {tenant} {host}. Subdomain/ct
	// providers default to the discovered host if this is empty.
	LinkTemplate string   `yaml:"link"`
	Notes        string   `yaml:"notes"`
	References   []string `yaml:"references"`
}

// Probe describes a single HTTP request. Template vars: {domain} {email} {org} {tenant}.
type Probe struct {
	Method  string            `yaml:"method"`
	URL     string            `yaml:"url"`
	Headers map[string]string `yaml:"headers"`
	Body    string            `yaml:"body"`
}

// DNSCheck describes a DNS record lookup and match patterns.
type DNSCheck struct {
	RecordType string   `yaml:"record_type"` // A|AAAA|MX|TXT|CNAME|NS
	Match      []string `yaml:"match"`       // regexes; any match = hit
}

// SuccessSignals defines how to decide a probe confirmed the provider.
type SuccessSignals struct {
	StatusCodes      []int       `yaml:"status_codes"`
	RedirectPatterns []string    `yaml:"redirect_patterns"` // regex over Location header
	BodyRegex        []string    `yaml:"body_regex"`        // body MUST match one of these
	BodyAbsent       []string    `yaml:"body_absent"`       // body must match NONE of these
	JSON             []JSONCheck `yaml:"json"`
	Match            string      `yaml:"match"` // "any" (default) | "all"
}

// Empty reports whether no signals are configured (any 2xx/3xx counts as hit).
func (s SuccessSignals) Empty() bool {
	return len(s.StatusCodes) == 0 && len(s.RedirectPatterns) == 0 &&
		len(s.BodyRegex) == 0 && len(s.BodyAbsent) == 0 && len(s.JSON) == 0
}

// JSONCheck is a single assertion over the JSON response body.
type JSONCheck struct {
	Path      string `yaml:"path"`       // dotted, e.g. "$.NameSpaceType"
	Equals    string `yaml:"equals"`     // optional exact-match assertion
	Exists    bool   `yaml:"exists"`     // if true, path just needs to exist
	ExtractAs string `yaml:"extract_as"` // capture the value as evidence under this key
}

// Status is the outcome of running a provider against a target.
type Status string

const (
	StatusDetected    Status = "detected"
	StatusNotDetected Status = "not_detected"
	StatusError       Status = "error"
	StatusSkipped     Status = "skipped" // e.g. active provider in passive mode
)

// Finding is the result of a single provider detection.
type Finding struct {
	Provider string            `json:"provider"`
	Category string            `json:"category,omitempty"`
	Status   Status            `json:"status"`
	Link     string            `json:"link,omitempty"`
	Evidence map[string]string `json:"evidence,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// ScanResult is the full output of a scan.
type ScanResult struct {
	Domain    string    `json:"domain"`
	Org       string    `json:"org"`
	Mode      Mode      `json:"mode"`
	Findings  []Finding `json:"findings"`
	CTHosts   []string  `json:"ct_hosts,omitempty"`
	Providers int       `json:"providers_scanned"`
}

// DetectedCount returns how many providers were detected.
func (r ScanResult) DetectedCount() int {
	n := 0
	for _, f := range r.Findings {
		if f.Status == StatusDetected {
			n++
		}
	}
	return n
}
