package output

import (
	"encoding/json"
	"io"
	"sort"

	"github.com/Selahattinozdmr/vibecheck/internal/rules"
	"github.com/Selahattinozdmr/vibecheck/internal/scanner"
	"github.com/Selahattinozdmr/vibecheck/internal/version"
)

// SARIF 2.1.0, trimmed to the fields GitHub Code Scanning actually reads.
// https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Help             sarifText      `json:"help"`
	Properties       sarifRuleProps `json:"properties"`
}

type sarifRuleProps struct {
	SecuritySeverity string   `json:"security-severity"`
	Tags             []string `json:"tags,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

func writeSARIF(w io.Writer, result *scanner.Result) error {
	ruleDefs := make(map[string]sarifRule)
	var log sarifLog
	log.Schema = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
	log.Version = "2.1.0"

	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           "vibecheck",
			InformationURI: "https://github.com/Selahattinozdmr/vibecheck",
			Version:        version.Version,
		}},
		Results: make([]sarifResult, 0, len(result.Findings)),
	}

	for _, f := range result.Findings {
		if _, ok := ruleDefs[f.RuleID]; !ok {
			ruleDefs[f.RuleID] = sarifRule{
				ID:               f.RuleID,
				ShortDescription: sarifText{Text: f.Description},
				FullDescription:  sarifText{Text: f.Why},
				Help:             sarifText{Text: f.Fix},
				Properties: sarifRuleProps{
					SecuritySeverity: securityScore(f.Severity),
					Tags:             []string{string(f.Category)},
				},
			}
		}

		run.Results = append(run.Results, sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifText{Text: f.Description + " — " + f.Fix},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: f.File},
					Region:           sarifRegion{StartLine: max1(f.Line), StartColumn: f.Column},
				},
			}},
		})
	}

	ids := make([]string, 0, len(ruleDefs))
	for id := range ruleDefs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, ruleDefs[id])
	}

	log.Runs = []sarifRun{run}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

// sarifLevel maps vibecheck severity to SARIF's level, which drives how
// GitHub Code Scanning badges the alert (error surfaces most prominently).
func sarifLevel(s rules.Severity) string {
	switch s {
	case rules.Critical, rules.High:
		return "error"
	case rules.Medium:
		return "warning"
	default:
		return "note"
	}
}

// securityScore maps severity to a CVSS-like score string in the 0-10 range,
// the convention GitHub's UI reads to further sort/badge results.
func securityScore(s rules.Severity) string {
	switch s {
	case rules.Critical:
		return "9.0"
	case rules.High:
		return "7.0"
	case rules.Medium:
		return "4.0"
	default:
		return "2.0"
	}
}

func max1(n int) int {
	if n < 1 {
		return 1
	}
	return n
}
