// Package output renders scan results as a terminal table, JSON, or CSV.
package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/caioluders/saasmap/internal/model"
)

// color codes; disabled when NO_COLOR is set or output is not a TTY.
const (
	cReset  = "\033[0m"
	cGreen  = "\033[32m"
	cRed    = "\033[31m"
	cYellow = "\033[33m"
	cGray   = "\033[90m"
	cBold   = "\033[1m"
)

var useColor = colorEnabled()

func colorEnabled() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func paint(s, color string) string {
	if !useColor {
		return s
	}
	return color + s + cReset
}

// Table writes a human-readable table to w.
func Table(w io.Writer, r model.ScanResult) {
	fmt.Fprintf(w, "\n%s  domain=%s  org=%s  mode=%s  providers=%d  detected=%d\n\n",
		paint("saasmap", cBold),
		r.Domain, orDash(r.Org), paint(string(r.Mode), cYellow),
		r.Providers, r.DetectedCount())

	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
		paint("PROVIDER", cBold), paint("CATEGORY", cBold),
		paint("STATUS", cBold), paint("EVIDENCE", cBold))

	findings := append([]model.Finding(nil), r.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		return statusRank(findings[i].Status) < statusRank(findings[j].Status)
	})
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
			f.Provider, f.Category, statusText(f.Status), evidenceText(f))
	}
	tw.Flush()
	fmt.Fprintln(w)
}

func statusRank(s model.Status) int {
	switch s {
	case model.StatusDetected:
		return 0
	case model.StatusError:
		return 1
	case model.StatusNotDetected:
		return 2
	default:
		return 3
	}
}

func statusText(s model.Status) string {
	switch s {
	case model.StatusDetected:
		return paint("● detected", cGreen)
	case model.StatusNotDetected:
		return paint("○ not found", cGray)
	case model.StatusError:
		return paint("! error", cRed)
	case model.StatusSkipped:
		return paint("- skipped", cYellow)
	default:
		return string(s)
	}
}

func evidenceText(f model.Finding) string {
	if f.Status == model.StatusError && f.Error != "" {
		return paint(truncate(f.Error, 60), cGray)
	}
	if f.Status == model.StatusSkipped && f.Error != "" {
		return paint(f.Error, cGray)
	}
	if len(f.Evidence) == 0 {
		return ""
	}
	keys := make([]string, 0, len(f.Evidence))
	for k := range f.Evidence {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+f.Evidence[k])
	}
	return truncate(strings.Join(parts, " "), 80)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// JSON writes the result as indented JSON.
func JSON(path string, r model.ScanResult) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// CSV writes findings as CSV.
func CSV(path string, r model.ScanResult) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	cw := csv.NewWriter(f)
	defer cw.Flush()
	if err := cw.Write([]string{"domain", "provider", "category", "status", "evidence", "error"}); err != nil {
		return err
	}
	for _, fd := range r.Findings {
		keys := make([]string, 0, len(fd.Evidence))
		for k := range fd.Evidence {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+"="+fd.Evidence[k])
		}
		if err := cw.Write([]string{
			r.Domain, fd.Provider, fd.Category, string(fd.Status),
			strings.Join(parts, " "), fd.Error,
		}); err != nil {
			return err
		}
	}
	return nil
}
