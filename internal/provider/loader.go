// Package provider loads and validates provider definitions from YAML.
//
// Definitions live in saasmap/providers/*.yaml and are embedded into the binary
// so it is self-contained. A custom directory can also be supplied at runtime.
package provider

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/caioluders/saasmap/internal/model"
	"gopkg.in/yaml.v3"
)

//go:embed all:defs
var embedded embed.FS

var validTechniques = map[model.Technique]bool{
	model.TechniqueCT:        true,
	model.TechniqueSubdomain: true,
	model.TechniqueHTTPProbe: true,
	model.TechniqueDNS:       true,
}

// LoadEmbedded returns the providers baked into the binary.
func LoadEmbedded() ([]*model.Provider, error) {
	return loadFS(embedded, "defs")
}

// LoadDir loads providers from an on-disk directory (overrides/extends embedded).
func LoadDir(dir string) ([]*model.Provider, error) {
	return loadFS(os.DirFS(dir), ".")
}

// Load returns embedded providers, plus any from dir if dir is non-empty.
// A provider from dir with the same name replaces the embedded one.
func Load(dir string) ([]*model.Provider, error) {
	base, err := LoadEmbedded()
	if err != nil {
		return nil, err
	}
	if dir == "" {
		return base, nil
	}
	extra, err := LoadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("loading providers from %s: %w", dir, err)
	}
	byName := make(map[string]*model.Provider, len(base))
	order := make([]string, 0, len(base))
	for _, p := range base {
		if _, ok := byName[p.Name]; !ok {
			order = append(order, p.Name)
		}
		byName[p.Name] = p
	}
	for _, p := range extra {
		if _, ok := byName[p.Name]; !ok {
			order = append(order, p.Name)
		}
		byName[p.Name] = p
	}
	out := make([]*model.Provider, 0, len(order))
	for _, n := range order {
		out = append(out, byName[n])
	}
	return out, nil
}

func loadFS(fsys fs.FS, root string) ([]*model.Provider, error) {
	var providers []*model.Provider
	err := fs.WalkDir(fsys, root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		data, err := fs.ReadFile(fsys, path)
		if err != nil {
			return fmt.Errorf("reading %s: %w", path, err)
		}
		var p model.Provider
		if err := yaml.Unmarshal(data, &p); err != nil {
			return fmt.Errorf("parsing %s: %w", path, err)
		}
		if err := Validate(&p); err != nil {
			return fmt.Errorf("invalid provider %s: %w", path, err)
		}
		providers = append(providers, &p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(providers, func(i, j int) bool { return providers[i].Name < providers[j].Name })
	return providers, nil
}

// Validate checks a provider definition is internally consistent.
func Validate(p *model.Provider) error {
	if p.Name == "" {
		return fmt.Errorf("missing name")
	}
	if !validTechniques[p.Technique] {
		return fmt.Errorf("unknown technique %q", p.Technique)
	}
	if p.Mode == "" {
		p.Mode = model.ModePassive
	}
	if p.Mode != model.ModePassive && p.Mode != model.ModeActive {
		return fmt.Errorf("mode must be passive or active, got %q", p.Mode)
	}
	if p.DisplayName == "" {
		p.DisplayName = p.Name
	}
	switch p.Technique {
	case model.TechniqueCT:
		if len(p.CTMatch) == 0 {
			return fmt.Errorf("ct technique requires ct_match")
		}
	case model.TechniqueSubdomain:
		if p.SubdomainTemplate == "" {
			return fmt.Errorf("subdomain technique requires subdomain_template")
		}
		if !strings.Contains(p.SubdomainTemplate, "{tenant}") {
			return fmt.Errorf("subdomain_template must contain {tenant}")
		}
		if p.Resolve == "" {
			p.Resolve = "dns"
		}
		if p.Resolve != "dns" && p.Resolve != "http" {
			return fmt.Errorf("resolve must be dns or http, got %q", p.Resolve)
		}
	case model.TechniqueHTTPProbe:
		if p.Probe == nil || p.Probe.URL == "" {
			return fmt.Errorf("http_probe technique requires probe.url")
		}
		if p.Probe.Method == "" {
			p.Probe.Method = "GET"
		}
	case model.TechniqueDNS:
		if p.DNS == nil || p.DNS.RecordType == "" {
			return fmt.Errorf("dns technique requires dns.record_type")
		}
	}
	if p.SuccessSignals.Match == "" {
		p.SuccessSignals.Match = "any"
	}
	if p.SuccessSignals.Match != "any" && p.SuccessSignals.Match != "all" {
		return fmt.Errorf("success_signals.match must be any or all")
	}
	// Compile every regex up front so a typo in a pattern fails loudly at load
	// time instead of being silently dropped (and never matching) at runtime.
	patterns := append([]string{}, p.CTMatch...)
	if p.DNS != nil {
		patterns = append(patterns, p.DNS.Match...)
	}
	patterns = append(patterns, p.SuccessSignals.RedirectPatterns...)
	patterns = append(patterns, p.SuccessSignals.BodyRegex...)
	patterns = append(patterns, p.SuccessSignals.BodyAbsent...)
	for _, pat := range patterns {
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("invalid regex %q: %w", pat, err)
		}
	}
	return nil
}
