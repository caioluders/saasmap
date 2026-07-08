package detect

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strings"

	"github.com/caioluders/saasmap/internal/model"
)

type dnsDetector struct{}

func (dnsDetector) Technique() model.Technique { return model.TechniqueDNS }

// Detect looks up a DNS record for the domain and matches its values against
// the provider's regexes (e.g. MX -> aspmx.l.google.com implies Google Workspace).
func (dnsDetector) Detect(ctx context.Context, p *model.Provider, t Target, d Deps) model.Finding {
	f := newFinding(p, model.StatusNotDetected)
	name := t.Domain
	values, err := d.Resolver.LookupRecord(ctx, name, p.DNS.RecordType)
	if err != nil {
		// NXDOMAIN / no records is "not detected", not an error worth surfacing.
		if isNoRecords(err) {
			return f
		}
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}
	res := make([]*regexp.Regexp, 0, len(p.DNS.Match))
	for _, pat := range p.DNS.Match {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		res = append(res, re)
	}
	for _, v := range values {
		lv := strings.ToLower(v)
		// no match patterns => any record present counts as a hit
		if len(res) == 0 {
			f.Status = model.StatusDetected
			f.Evidence["record"] = v
			f.Link = link(p, baseVars(t), v)
			return f
		}
		for _, re := range res {
			if re.MatchString(lv) {
				f.Status = model.StatusDetected
				f.Evidence["record"] = v
				f.Evidence["matched"] = re.String()
				f.Link = link(p, baseVars(t), v)
				return f
			}
		}
	}
	return f
}

// isNoRecords reports whether the lookup failed because the name/record simply
// doesn't exist (a clean negative) rather than because of a network/resolver
// failure (which should surface as an error, not a silent "not detected").
func isNoRecords(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound
	}
	return false
}
