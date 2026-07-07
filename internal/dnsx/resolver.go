// Package dnsx provides an async-friendly DNS resolver with a configurable list
// of upstream resolvers and automatic fallback between them. A Resolver
// interface is exposed so tests can inject a fake without touching the network.
package dnsx

import (
	"context"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/caioluders/saasmap/internal/ratelimit"
)

// Resolver is the DNS surface saasmap depends on.
type Resolver interface {
	// LookupHost returns A/AAAA addresses; a non-empty slice means the name resolves.
	LookupHost(ctx context.Context, host string) ([]string, error)
	// LookupRecord returns record values for the given type (MX|TXT|NS|CNAME|A|AAAA).
	LookupRecord(ctx context.Context, name, recordType string) ([]string, error)
}

// DefaultResolvers are public resolvers tried in order.
var DefaultResolvers = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}

type netResolver struct {
	res     *net.Resolver
	limiter *ratelimit.Limiter
}

// New builds a Resolver querying the given "ip:port" servers with fallback.
// If servers is empty the system resolver is used.
func New(servers []string, timeout time.Duration, limiter *ratelimit.Limiter) Resolver {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	r := &net.Resolver{}
	if len(servers) > 0 {
		r.PreferGo = true
		r.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			var lastErr error
			for _, srv := range servers {
				conn, err := d.DialContext(ctx, network, srv)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		}
	}
	return &netResolver{res: r, limiter: limiter}
}

func (n *netResolver) acquire(ctx context.Context, host string) (func(), error) {
	if n.limiter == nil {
		return func() {}, nil
	}
	if err := n.limiter.Acquire(ctx, "dns:"+host); err != nil {
		return nil, err
	}
	return n.limiter.Release, nil
}

func (n *netResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	release, err := n.acquire(ctx, host)
	if err != nil {
		return nil, err
	}
	defer release()
	return n.res.LookupHost(ctx, host)
}

func (n *netResolver) LookupRecord(ctx context.Context, name, recordType string) ([]string, error) {
	release, err := n.acquire(ctx, name)
	if err != nil {
		return nil, err
	}
	defer release()

	switch strings.ToUpper(recordType) {
	case "MX":
		mxs, err := n.res.LookupMX(ctx, name)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(mxs))
		for _, mx := range mxs {
			out = append(out, strings.TrimSuffix(mx.Host, "."))
		}
		sort.Strings(out)
		return out, nil
	case "TXT":
		return n.res.LookupTXT(ctx, name)
	case "NS":
		nss, err := n.res.LookupNS(ctx, name)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(nss))
		for _, ns := range nss {
			out = append(out, strings.TrimSuffix(ns.Host, "."))
		}
		sort.Strings(out)
		return out, nil
	case "CNAME":
		cname, err := n.res.LookupCNAME(ctx, name)
		if err != nil {
			return nil, err
		}
		return []string{strings.TrimSuffix(cname, ".")}, nil
	case "A", "AAAA", "":
		return n.res.LookupHost(ctx, name)
	default:
		return n.res.LookupHost(ctx, name)
	}
}
