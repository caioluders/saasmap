// Package testutil provides network-free fakes for tests: an HTTP RoundTripper
// driven by a function and a static DNS resolver. No test touches the network.
package testutil

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
)

// RoundTripFunc adapts a function to http.RoundTripper.
type RoundTripFunc func(*http.Request) (*http.Response, error)

// RoundTrip implements http.RoundTripper.
func (f RoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Resp builds an *http.Response with the given status, headers and body.
func Resp(status int, headers map[string]string, body string) *http.Response {
	h := http.Header{}
	for k, v := range headers {
		h.Set(k, v)
	}
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// FakeResolver is a static, in-memory dnsx.Resolver.
type FakeResolver struct {
	Hosts   map[string][]string            // host -> addresses
	Records map[string]map[string][]string // name -> recordType -> values
}

func notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// LookupHost returns configured addresses or a not-found error.
func (f FakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if a, ok := f.Hosts[host]; ok && len(a) > 0 {
		return a, nil
	}
	return nil, notFound(host)
}

// LookupRecord returns configured records or a not-found error.
func (f FakeResolver) LookupRecord(_ context.Context, name, recordType string) ([]string, error) {
	if m, ok := f.Records[name]; ok {
		if v, ok := m[recordType]; ok {
			return v, nil
		}
	}
	return nil, notFound(name)
}
