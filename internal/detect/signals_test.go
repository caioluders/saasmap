package detect

import (
	"testing"

	"github.com/caioluders/saasmap/internal/httpx"
	"github.com/caioluders/saasmap/internal/model"
)

func TestEvalSignalsStatus(t *testing.T) {
	s := model.SuccessSignals{StatusCodes: []int{200, 302}, Match: "any"}
	if ok, _ := evalSignals(&httpx.Response{Status: 302}, s); !ok {
		t.Error("302 should match")
	}
	if ok, _ := evalSignals(&httpx.Response{Status: 404}, s); ok {
		t.Error("404 should not match")
	}
}

func TestEvalSignalsEmptyDefaultsTo2xx3xx(t *testing.T) {
	var s model.SuccessSignals
	if ok, _ := evalSignals(&httpx.Response{Status: 204}, s); !ok {
		t.Error("empty signals: 204 should count as hit")
	}
	if ok, _ := evalSignals(&httpx.Response{Status: 500}, s); ok {
		t.Error("empty signals: 500 should not count")
	}
}

func TestEvalSignalsRedirect(t *testing.T) {
	s := model.SuccessSignals{RedirectPatterns: []string{`/hc(/|\?|$)`}, Match: "any"}
	ok, ev := evalSignals(&httpx.Response{Status: 301, Location: "https://x.zendesk.com/hc"}, s)
	if !ok {
		t.Error("/hc redirect should match")
	}
	if ev["location"] == "" {
		t.Error("expected location evidence")
	}
	if ok, _ := evalSignals(&httpx.Response{Status: 301, Location: "https://www.zendesk.com/app/help-center-closed/"}, s); ok {
		t.Error("help-center-closed should not match")
	}
}

func TestEvalSignalsMatchAll(t *testing.T) {
	s := model.SuccessSignals{
		StatusCodes: []int{200},
		BodyRegex:   []string{"cloudId"},
		Match:       "all",
	}
	if ok, _ := evalSignals(&httpx.Response{Status: 200, Body: []byte(`{"cloudId":"x"}`)}, s); !ok {
		t.Error("all: both pass -> match")
	}
	if ok, _ := evalSignals(&httpx.Response{Status: 200, Body: []byte(`nope`)}, s); ok {
		t.Error("all: body fails -> no match")
	}
}

func TestEvalSignalsJSONExtract(t *testing.T) {
	s := model.SuccessSignals{
		Match: "all",
		JSON: []model.JSONCheck{
			{Path: "$.account_type", Equals: "Managed"},
			{Path: "$.domain_name", ExtractAs: "tenant"},
		},
	}
	body := []byte(`{"account_type":"Managed","domain_name":"acme.com"}`)
	ok, ev := evalSignals(&httpx.Response{Status: 200, Body: body}, s)
	if !ok {
		t.Fatal("expected match")
	}
	if ev["tenant"] != "acme.com" {
		t.Errorf("extract: got %q", ev["tenant"])
	}
	// wrong equals -> no match
	s.JSON[0].Equals = "Federated"
	if ok, _ := evalSignals(&httpx.Response{Status: 200, Body: body}, s); ok {
		t.Error("equals mismatch should fail")
	}
}

func TestJSONPath(t *testing.T) {
	doc := map[string]interface{}{
		"a": map[string]interface{}{"b": []interface{}{"x", "y"}},
		"n": float64(42),
	}
	if v, ok := jsonPath(doc, "$.a.b[1]"); !ok || v != "y" {
		t.Errorf("a.b[1]: got %v ok=%v", v, ok)
	}
	if v, ok := jsonPath(doc, "n"); !ok || valToString(v) != "42" {
		t.Errorf("n: got %v ok=%v", v, ok)
	}
	if _, ok := jsonPath(doc, "$.missing"); ok {
		t.Error("missing path should be !ok")
	}
}
