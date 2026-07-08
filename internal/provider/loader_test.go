package provider

import (
	"testing"

	"github.com/caioluders/saasmap/internal/model"
)

func TestLoadEmbedded(t *testing.T) {
	providers, err := LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	if len(providers) < 8 {
		t.Fatalf("expected >= 8 embedded providers, got %d", len(providers))
	}
	// every embedded provider must validate and use a known technique
	seen := map[model.Technique]bool{}
	names := map[string]bool{}
	for _, p := range providers {
		if names[p.Name] {
			t.Errorf("duplicate provider name %q", p.Name)
		}
		names[p.Name] = true
		if err := Validate(p); err != nil {
			t.Errorf("provider %q invalid: %v", p.Name, err)
		}
		seen[p.Technique] = true
	}
	// all four techniques should be represented across the example set
	for _, tech := range []model.Technique{
		model.TechniqueCT, model.TechniqueSubdomain,
		model.TechniqueHTTPProbe, model.TechniqueDNS,
	} {
		if !seen[tech] {
			t.Errorf("no embedded provider exercises technique %q", tech)
		}
	}
}

func TestValidateDefaults(t *testing.T) {
	p := &model.Provider{
		Name: "x", Category: "test", Technique: model.TechniqueSubdomain,
		SubdomainTemplate: "{tenant}.example.com",
	}
	if err := Validate(p); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.Mode != model.ModePassive {
		t.Errorf("mode default: got %q want passive", p.Mode)
	}
	if p.Resolve != "dns" {
		t.Errorf("resolve default: got %q want dns", p.Resolve)
	}
	if p.SuccessSignals.Match != "any" {
		t.Errorf("match default: got %q want any", p.SuccessSignals.Match)
	}
	if p.DisplayName != "x" {
		t.Errorf("display_name default: got %q", p.DisplayName)
	}
}

func TestValidateErrors(t *testing.T) {
	cases := map[string]*model.Provider{
		"missing name":     {Category: "c", Technique: model.TechniqueDNS, DNS: &model.DNSCheck{RecordType: "MX"}},
		"unknown tech":     {Name: "n", Category: "c", Technique: "bogus"},
		"subdomain no tpl": {Name: "n", Category: "c", Technique: model.TechniqueSubdomain},
		"http no url":      {Name: "n", Category: "c", Technique: model.TechniqueHTTPProbe},
		"ct no match":      {Name: "n", Category: "c", Technique: model.TechniqueCT},
		"dns no record":    {Name: "n", Category: "c", Technique: model.TechniqueDNS},
	}
	for name, p := range cases {
		if err := Validate(p); err == nil {
			t.Errorf("%s: expected validation error, got nil", name)
		}
	}
}

func TestValidateRejectsBadRegex(t *testing.T) {
	p := &model.Provider{
		Name: "x", Technique: model.TechniqueCT,
		CTMatch: []string{"(unbalanced"},
	}
	if err := Validate(p); err == nil {
		t.Error("expected error for malformed ct_match regex")
	}
}

func TestValidateCategoryOptional(t *testing.T) {
	p := &model.Provider{
		Name: "x", Technique: model.TechniqueDNS,
		DNS: &model.DNSCheck{RecordType: "MX"},
	}
	if err := Validate(p); err != nil {
		t.Errorf("category should be optional, got %v", err)
	}
}
