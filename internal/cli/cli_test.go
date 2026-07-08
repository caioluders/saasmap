package cli

import (
	"reflect"
	"testing"
)

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"acme.com":               "acme.com",
		"HTTPS://Acme.COM/path":  "acme.com",
		"http://acme.com:8080/x": "acme.com",
		"acme.com.":              "acme.com",
		"  sub.acme.com  ":       "sub.acme.com",
		"notadomain":             "",
		"":                       "",
		"https://x.y.z/a?b=c#d":  "x.y.z",
	}
	for in, want := range cases {
		if got := normalizeDomain(in); got != want {
			t.Errorf("normalizeDomain(%q)=%q want %q", in, got, want)
		}
	}
}

func TestSplitCSV(t *testing.T) {
	if got := splitCSV(" a, b ,,c "); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Errorf("splitCSV got %v", got)
	}
	if got := splitCSV("  "); got != nil {
		t.Errorf("expected nil, got %v", got)
	}
}

func TestSplitOperands(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantDom string
	}{
		{"domain first", []string{"acme.com", "--active"}, "acme.com"},
		{"domain last", []string{"--active", "acme.com"}, "acme.com"},
		{"domain between value flag and bool", []string{"--org", "acme", "acme.com", "--active"}, "acme.com"},
		{"flag=value form", []string{"--org=acme", "acme.com"}, "acme.com"},
		{"double dash", []string{"--active", "--", "acme.com"}, "acme.com"},
	}
	for _, c := range cases {
		_, operands := splitOperands(c.args, scanValueFlags)
		if len(operands) != 1 || operands[0] != c.wantDom {
			t.Errorf("%s: operands=%v want [%s]", c.name, operands, c.wantDom)
		}
	}
}

func TestResolverList(t *testing.T) {
	got := resolverList("1.1.1.1,8.8.8.8:5353")
	want := []string{"1.1.1.1:53", "8.8.8.8:5353"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("resolverList got %v want %v", got, want)
	}
	if def := resolverList(""); len(def) == 0 {
		t.Error("empty should return defaults")
	}
}
