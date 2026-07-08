package detect

import (
	"context"

	"github.com/caioluders/saasmap/internal/model"
)

type httpProbeDetector struct{}

func (httpProbeDetector) Technique() model.Technique { return model.TechniqueHTTPProbe }

// Detect issues the provider's configured HTTP request and evaluates its
// success signals. Only queries public discovery endpoints — never authenticates.
func (httpProbeDetector) Detect(ctx context.Context, p *model.Provider, t Target, d Deps) model.Finding {
	f := newFinding(p, model.StatusNotDetected)
	vars := baseVars(t)

	url := expand(p.Probe.URL, vars)
	body := expand(p.Probe.Body, vars)
	headers := map[string]string{}
	for k, v := range p.Probe.Headers {
		headers[k] = expand(v, vars)
	}

	resp, err := d.HTTP.Do(ctx, p.Probe.Method, url, headers, body)
	if err != nil {
		f.Status = model.StatusError
		f.Error = err.Error()
		return f
	}
	ok, evidence := evalSignals(resp, p.SuccessSignals)
	for k, v := range evidence {
		f.Evidence[k] = v
	}
	f.Evidence["url"] = url
	if ok {
		f.Status = model.StatusDetected
		// Prefer link_template, then a URL/issuer extracted from the response,
		// then the probed URL.
		fallback := url
		for _, k := range []string{"url", "issuer", "web_url"} {
			if v, present := evidence[k]; present && v != "" {
				fallback = v
				break
			}
		}
		f.Link = link(p, vars, fallback)
	}
	return f
}
