package detect

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/caioluders/saasmap/internal/httpx"
	"github.com/caioluders/saasmap/internal/model"
	"github.com/caioluders/saasmap/internal/testutil"
)

func clientWith(fn func(*http.Request) (*http.Response, error)) *httpx.Client {
	return httpx.New(httpx.Config{Transport: testutil.RoundTripFunc(fn)})
}

func TestHTTPProbeDetector(t *testing.T) {
	p := &model.Provider{
		Name: "m365", Category: "productivity", Technique: model.TechniqueHTTPProbe,
		Probe: &model.Probe{Method: "GET", URL: "https://login.example/{email}"},
		SuccessSignals: model.SuccessSignals{
			Match:     "any",
			BodyRegex: []string{`"account_type"\s*:\s*"(Managed|Federated)"`},
			JSON:      []model.JSONCheck{{Path: "$.domain_name", ExtractAs: "tenant"}},
		},
	}
	client := clientWith(func(r *http.Request) (*http.Response, error) {
		if !strings.Contains(r.URL.String(), "admin@acme.com") {
			t.Errorf("email template not expanded: %s", r.URL)
		}
		return testutil.Resp(200, nil, `{"account_type":"Managed","domain_name":"acme.com"}`), nil
	})
	d := Deps{HTTP: client}
	f := httpProbeDetector{}.Detect(context.Background(), p, Target{Domain: "acme.com"}, d)
	if f.Status != model.StatusDetected {
		t.Fatalf("status=%s err=%s", f.Status, f.Error)
	}
	if f.Evidence["tenant"] != "acme.com" {
		t.Errorf("tenant evidence=%q", f.Evidence["tenant"])
	}
}

func TestDNSDetector(t *testing.T) {
	p := &model.Provider{
		Name: "google", Category: "productivity", Technique: model.TechniqueDNS,
		DNS: &model.DNSCheck{RecordType: "MX", Match: []string{`aspmx\.l\.google\.com$`}},
	}
	res := testutil.FakeResolver{Records: map[string]map[string][]string{
		"acme.com": {"MX": {"alt1.aspmx.l.google.com", "aspmx.l.google.com"}},
	}}
	d := Deps{Resolver: res}
	f := dnsDetector{}.Detect(context.Background(), p, Target{Domain: "acme.com"}, d)
	if f.Status != model.StatusDetected {
		t.Fatalf("expected detected, got %s", f.Status)
	}
	// domain without matching MX -> not detected
	f2 := dnsDetector{}.Detect(context.Background(), p, Target{Domain: "other.com"}, d)
	if f2.Status != model.StatusNotDetected {
		t.Errorf("expected not_detected for other.com, got %s", f2.Status)
	}
}

func TestSubdomainDNSDetector(t *testing.T) {
	p := &model.Provider{
		Name: "zoom", Category: "video", Technique: model.TechniqueSubdomain,
		SubdomainTemplate: "{tenant}.zoom.us", Resolve: "dns",
		TenantSources: []string{"domain_label"},
	}
	res := testutil.FakeResolver{Hosts: map[string][]string{"acme.zoom.us": {"1.2.3.4"}}}
	d := Deps{Resolver: res}
	f := subdomainDetector{}.Detect(context.Background(), p, Target{Domain: "acme.com"}, d)
	if f.Status != model.StatusDetected {
		t.Fatalf("expected detected, got %s (%s)", f.Status, f.Error)
	}
	if f.Evidence["tenant"] != "acme" || f.Evidence["host"] != "acme.zoom.us" {
		t.Errorf("evidence=%v", f.Evidence)
	}
	// wildcard-free negative: unknown tenant does not resolve
	f2 := subdomainDetector{}.Detect(context.Background(), p, Target{Domain: "nobody.com"}, d)
	if f2.Status != model.StatusNotDetected {
		t.Errorf("expected not_detected, got %s", f2.Status)
	}
}

func TestSubdomainHTTPDetector(t *testing.T) {
	p := &model.Provider{
		Name: "atlassian", Category: "development", Technique: model.TechniqueSubdomain,
		SubdomainTemplate: "{tenant}.atlassian.net", Resolve: "http",
		ProbePath:     "/_edge/tenant_info",
		TenantSources: []string{"domain_label"},
		SuccessSignals: model.SuccessSignals{
			Match: "any", StatusCodes: []int{200},
			JSON: []model.JSONCheck{{Path: "$.cloudId", ExtractAs: "cloud_id"}},
		},
	}
	// active tenant -> 200 + cloudId; anything else -> 404 (models wildcard DNS)
	client := clientWith(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Host, "acme.") && strings.HasSuffix(r.URL.Path, "/_edge/tenant_info") {
			return testutil.Resp(200, nil, `{"cloudId":"abc-123"}`), nil
		}
		return testutil.Resp(404, nil, "not found"), nil
	})
	d := Deps{HTTP: client}
	f := subdomainDetector{}.Detect(context.Background(), p, Target{Domain: "acme.com"}, d)
	if f.Status != model.StatusDetected || f.Evidence["cloud_id"] != "abc-123" {
		t.Fatalf("expected detected w/ cloud_id, got %s ev=%v", f.Status, f.Evidence)
	}
	f2 := subdomainDetector{}.Detect(context.Background(), p, Target{Domain: "nobody.com"}, d)
	if f2.Status != model.StatusNotDetected {
		t.Errorf("expected not_detected (404), got %s", f2.Status)
	}
}

// Deactivated/deleted tenants must not be reported as detected.
func TestSubdomainHTTPRejectsDeadTenants(t *testing.T) {
	// Slack: Enterprise Grid 302-redirects; regular workspace returns a live 200;
	// a deleted workspace returns 200 with a "Workspace Deleted" body.
	slack := &model.Provider{
		Name: "slack", Category: "communication", Technique: model.TechniqueSubdomain,
		SubdomainTemplate: "{tenant}.slack.com", Resolve: "http",
		TenantSources: []string{"domain_label"},
		SuccessSignals: model.SuccessSignals{
			Match: "all", StatusCodes: []int{200, 301, 302},
			BodyAbsent: []string{"Workspace Deleted", "been deleted"},
		},
	}
	enterprise := clientWith(func(r *http.Request) (*http.Response, error) {
		return testutil.Resp(302, map[string]string{"Location": "https://acme.enterprise.slack.com/r-t1"}, ""), nil
	})
	regular := clientWith(func(r *http.Request) (*http.Response, error) {
		return testutil.Resp(200, nil, "<title>Slack</title><body>sign in</body>"), nil
	})
	deleted := clientWith(func(r *http.Request) (*http.Response, error) {
		return testutil.Resp(200, nil, "<title>Workspace Deleted | Slack</title>this has been deleted"), nil
	})
	if f := (subdomainDetector{}).Detect(context.Background(), slack, Target{Domain: "acme.com"}, Deps{HTTP: enterprise}); f.Status != model.StatusDetected {
		t.Errorf("enterprise slack (302) should detect, got %s", f.Status)
	}
	if f := (subdomainDetector{}).Detect(context.Background(), slack, Target{Domain: "acme.com"}, Deps{HTTP: regular}); f.Status != model.StatusDetected {
		t.Errorf("regular live slack (200) should detect, got %s", f.Status)
	}
	if f := (subdomainDetector{}).Detect(context.Background(), slack, Target{Domain: "acme.com"}, Deps{HTTP: deleted}); f.Status != model.StatusNotDetected {
		t.Errorf("deleted slack (200) should NOT detect, got %s", f.Status)
	}

	// Atlassian: live root is 200/302; deactivated is 503.
	atl := &model.Provider{
		Name: "atlassian", Category: "development", Technique: model.TechniqueSubdomain,
		SubdomainTemplate: "{tenant}.atlassian.net", Resolve: "http", ProbePath: "/",
		TenantSources:  []string{"domain_label"},
		SuccessSignals: model.SuccessSignals{Match: "any", StatusCodes: []int{200, 302}},
	}
	deact := clientWith(func(r *http.Request) (*http.Response, error) {
		return testutil.Resp(503, nil, "Jira has been deactivated"), nil
	})
	if f := (subdomainDetector{}).Detect(context.Background(), atl, Target{Domain: "acme.com"}, Deps{HTTP: deact}); f.Status != model.StatusNotDetected {
		t.Errorf("deactivated atlassian (503) should NOT detect, got %s", f.Status)
	}
}

func TestCTDetector(t *testing.T) {
	p := &model.Provider{
		Name: "okta", Category: "identity", Technique: model.TechniqueCT,
		CTMatch: []string{`(^|\.)sso\.`, `\.okta\.com$`},
	}
	crtJSON := `[{"name_value":"sso.corp.acme.com\nwww.acme.com","common_name":"acme.com"}]`
	client := clientWith(func(r *http.Request) (*http.Response, error) {
		return testutil.Resp(200, nil, crtJSON), nil
	})
	d := Deps{HTTP: client, CT: NewCTCache(client)}
	f := ctDetector{}.Detect(context.Background(), p, Target{Domain: "acme.com"}, d)
	if f.Status != model.StatusDetected {
		t.Fatalf("expected detected, got %s (%s)", f.Status, f.Error)
	}
	if f.Evidence["ct_host"] != "sso.corp.acme.com" {
		t.Errorf("ct_host=%q", f.Evidence["ct_host"])
	}
}

func TestTenantCandidates(t *testing.T) {
	p := &model.Provider{TenantSources: []string{"domain_label", "org_name", "wordlist"}}
	got := tenantCandidates(p, Target{Domain: "acme.com", Org: "Acme Inc", Wordlist: []string{"acmehq"}})
	want := map[string]bool{"acme": true, "acmeinc": true, "acme inc": true, "acmehq": true}
	for _, g := range got {
		delete(want, g)
	}
	if len(want) != 0 {
		t.Errorf("missing candidates %v (got %v)", want, got)
	}
}
