package detect

import (
	"context"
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
			return f
		}
		for _, re := range res {
			if re.MatchString(lv) {
				f.Status = model.StatusDetected
				f.Evidence["record"] = v
				f.Evidence["matched"] = re.String()
				return f
			}
		}
	}
	return f
}

func isNoRecords(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "no such host") ||
		strings.Contains(s, "not found") ||
		strings.Contains(s, "no ") // "no MX records" etc.
}
