package output

import (
	"encoding/json"
	"io"

	"github.com/Selahattinozdmr/vibecheck/internal/scanner"
)

// jsonReport is the stable shape of `--format json` output. It's a distinct
// type from scanner.Result (rather than marshaling that directly) so
// internal fields can change without breaking anyone parsing this output in
// CI.
type jsonReport struct {
	FilesScanned int           `json:"files_scanned"`
	RulesRun     int           `json:"rules_run"`
	RulesSkipped []string      `json:"rules_skipped,omitempty"`
	Findings     []jsonFinding `json:"findings"`
}

type jsonFinding struct {
	RuleID      string   `json:"rule_id"`
	Description string   `json:"description"`
	Category    string   `json:"category"`
	Severity    string   `json:"severity"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Column      int      `json:"column"`
	Match       string   `json:"match"`
	Why         string   `json:"why"`
	Fix         string   `json:"fix"`
	References  []string `json:"references,omitempty"`
}

func writeJSON(w io.Writer, result *scanner.Result) error {
	report := jsonReport{
		FilesScanned: result.FilesScanned,
		RulesRun:     result.RulesRun,
		RulesSkipped: result.RulesSkipped,
		Findings:     make([]jsonFinding, 0, len(result.Findings)),
	}
	for _, f := range result.Findings {
		report.Findings = append(report.Findings, jsonFinding{
			RuleID:      f.RuleID,
			Description: f.Description,
			Category:    string(f.Category),
			Severity:    string(f.Severity),
			File:        f.File,
			Line:        f.Line,
			Column:      f.Column,
			Match:       f.Match,
			Why:         f.Why,
			Fix:         f.Fix,
			References:  f.References,
		})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}
