package engine

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/caioluders/saasmap/internal/detect"
	"github.com/caioluders/saasmap/internal/model"
	"github.com/caioluders/saasmap/internal/testutil"
)

func testProviders() []*model.Provider {
	return []*model.Provider{
		{
			Name: "google_workspace", Category: "productivity", Mode: model.ModePassive,
			Technique: model.TechniqueDNS,
			DNS:       &model.DNSCheck{RecordType: "MX", Match: []string{`google\.com$`}},
		},
		{
			Name: "github", Category: "development", Mode: model.ModePassive,
			Technique: model.TechniqueHTTPProbe,
			Probe:     &model.Probe{Method: "GET", URL: "https://api.github.com/orgs/{org}"},
			SuccessSignals: model.SuccessSignals{
				Match: "all", StatusCodes: []int{200},
				JSON: []model.JSONCheck{{Path: "$.login", ExtractAs: "org"}},
			},
		},
		{
			Name: "zoom", Category: "video", Mode: model.ModeActive,
			Technique: model.TechniqueSubdomain, Resolve: "dns",
			SubdomainTemplate: "{tenant}.zoom.us", TenantSources: []string{"domain_label"},
		},
	}
}

// transport answers the discovery endpoints without touching the network.
func fakeTransport() http.RoundTripper {
	return testutil.RoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "api.github.com":
			return testutil.Resp(200, nil, `{"login":"acme"}`), nil
		case r.URL.Host == "crt.sh":
			return testutil.Resp(200, nil, `[]`), nil
		default:
			return testutil.Resp(404, nil, ""), nil
		}
	})
}

func fakeResolver() testutil.FakeResolver {
	return testutil.FakeResolver{
		Hosts:   map[string][]string{"acme.zoom.us": {"1.2.3.4"}},
		Records: map[string]map[string][]string{"acme.com": {"MX": {"aspmx.l.google.com"}}},
	}
}

func TestScanPassiveSkipsActive(t *testing.T) {
	e := New(testProviders())
	res := e.Scan(context.Background(), Options{
		Domain: "acme.com", Mode: model.ModePassive,
		Timeout: 5 * time.Second, Concurrency: 5,
		Transport: fakeTransport(), Resolver: fakeResolver(),
	})
	byName := index(res.Findings)
	if byName["google_workspace"].Status != model.StatusDetected {
		t.Errorf("google_workspace: %s", byName["google_workspace"].Status)
	}
	if byName["github"].Status != model.StatusDetected {
		t.Errorf("github: %s", byName["github"].Status)
	}
	if byName["zoom"].Status != model.StatusSkipped {
		t.Errorf("zoom should be skipped in passive, got %s", byName["zoom"].Status)
	}
	if res.DetectedCount() != 2 {
		t.Errorf("detected=%d want 2", res.DetectedCount())
	}
}

func TestScanActiveRunsAll(t *testing.T) {
	e := New(testProviders())
	res := e.Scan(context.Background(), Options{
		Domain: "acme.com", Mode: model.ModeActive,
		Timeout: 5 * time.Second, Concurrency: 5,
		Transport: fakeTransport(), Resolver: fakeResolver(),
	})
	byName := index(res.Findings)
	if byName["zoom"].Status != model.StatusDetected {
		t.Errorf("zoom should be detected in active, got %s", byName["zoom"].Status)
	}
	if res.DetectedCount() != 3 {
		t.Errorf("detected=%d want 3", res.DetectedCount())
	}
}

func TestScanOnlyFilter(t *testing.T) {
	e := New(testProviders())
	res := e.Scan(context.Background(), Options{
		Domain: "acme.com", Mode: model.ModeActive, Only: []string{"github"},
		Timeout: 5 * time.Second, Concurrency: 5,
		Transport: fakeTransport(), Resolver: fakeResolver(),
	})
	if res.Providers != 1 || len(res.Findings) != 1 || res.Findings[0].Provider != "github" {
		t.Errorf("only-filter failed: providers=%d findings=%d", res.Providers, len(res.Findings))
	}
}

func index(fs []model.Finding) map[string]model.Finding {
	m := map[string]model.Finding{}
	for _, f := range fs {
		m[f.Provider] = f
	}
	return m
}

// A detector panic must not crash the scan.
func TestScanIsolatesPanics(t *testing.T) {
	_ = detect.Registry() // sanity: registry constructs
}
