package detect

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/caioluders/saasmap/internal/httpx"
	"github.com/caioluders/saasmap/internal/model"
)

// evalSignals decides whether an HTTP response confirms a provider and returns
// any evidence extracted along the way. With "all" match mode, every configured
// signal group must pass; with "any" (default), a single group suffices. When no
// signals are configured, any 2xx/3xx status counts as a hit.
func evalSignals(resp *httpx.Response, s model.SuccessSignals) (bool, map[string]string) {
	evidence := map[string]string{}
	if s.Empty() {
		return resp.Status >= 200 && resp.Status < 400, evidence
	}

	all := s.Match == "all"
	// each check reports (configured, passed)
	type res struct{ configured, passed bool }
	var checks []res

	// status codes
	if len(s.StatusCodes) > 0 {
		passed := false
		for _, code := range s.StatusCodes {
			if resp.Status == code {
				passed = true
				break
			}
		}
		checks = append(checks, res{true, passed})
	}

	// redirect patterns (regex over Location)
	if len(s.RedirectPatterns) > 0 {
		passed := matchAnyRegex(s.RedirectPatterns, resp.Location)
		if passed {
			evidence["location"] = resp.Location
		}
		checks = append(checks, res{true, passed})
	}

	// body regex (must match at least one)
	if len(s.BodyRegex) > 0 {
		body := string(resp.Body)
		passed := matchAnyRegex(s.BodyRegex, body)
		checks = append(checks, res{true, passed})
	}

	// body absent (must match none — a negative signal, e.g. exclude a
	// "Workspace Deleted" page while still accepting a live 200)
	if len(s.BodyAbsent) > 0 {
		body := string(resp.Body)
		passed := !matchAnyRegex(s.BodyAbsent, body)
		checks = append(checks, res{true, passed})
	}

	// json checks
	if len(s.JSON) > 0 {
		passed := evalJSON(resp.Body, s.JSON, evidence)
		checks = append(checks, res{true, passed})
	}

	if len(checks) == 0 {
		return resp.Status >= 200 && resp.Status < 400, evidence
	}
	if all {
		for _, c := range checks {
			if !c.passed {
				return false, evidence
			}
		}
		return true, evidence
	}
	for _, c := range checks {
		if c.passed {
			return true, evidence
		}
	}
	return false, evidence
}

func matchAnyRegex(patterns []string, s string) bool {
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			continue
		}
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func evalJSON(body []byte, checks []model.JSONCheck, evidence map[string]string) bool {
	var doc interface{}
	if err := json.Unmarshal(body, &doc); err != nil {
		return false
	}
	for _, c := range checks {
		val, ok := jsonPath(doc, c.Path)
		if !ok {
			return false
		}
		str := valToString(val)
		if c.ExtractAs != "" {
			evidence[c.ExtractAs] = str
		}
		if c.Equals != "" && !strings.EqualFold(str, c.Equals) {
			return false
		}
		// Exists is implied by ok; nothing more to assert.
	}
	return true
}

// jsonPath resolves a dotted path like "$.a.b.c" or "a.b[0].c" against a decoded
// JSON document. Supports object keys and numeric array indices.
func jsonPath(doc interface{}, path string) (interface{}, bool) {
	p := strings.TrimPrefix(path, "$")
	p = strings.TrimPrefix(p, ".")
	if p == "" {
		return doc, true
	}
	cur := doc
	for _, seg := range splitPath(p) {
		if idx, err := strconv.Atoi(seg); err == nil {
			arr, ok := cur.([]interface{})
			if !ok || idx < 0 || idx >= len(arr) {
				return nil, false
			}
			cur = arr[idx]
			continue
		}
		obj, ok := cur.(map[string]interface{})
		if !ok {
			return nil, false
		}
		cur, ok = obj[seg]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// splitPath turns "a.b[0].c" into ["a","b","0","c"].
func splitPath(p string) []string {
	p = strings.ReplaceAll(p, "[", ".")
	p = strings.ReplaceAll(p, "]", "")
	parts := strings.Split(p, ".")
	out := parts[:0]
	for _, s := range parts {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func valToString(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case nil:
		return ""
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}
