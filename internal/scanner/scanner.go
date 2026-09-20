// Package scanner walks a project directory and runs every applicable rule
// against it, producing the Finding list that output formatters render.
package scanner

import (
	"os"
	"path/filepath"

	"github.com/Selahattinozdmr/vibecheck/internal/rules"
)

// Options configures one scan run.
type Options struct {
	// Root is the directory to scan.
	Root string
	// Rules is every rule that could apply; Options filters them further by
	// MinSeverity/Only/Skip before running.
	Rules []*rules.Rule
	// MinSeverity drops findings below this severity. Empty means no filter.
	MinSeverity rules.Severity
	// Only, if non-empty, restricts the scan to these categories
	// (--only secrets,auth). Empty means all categories.
	Only []rules.Category
	// Skip excludes these categories even if Only would include them
	// (--skip deps).
	Skip []rules.Category
}

// Result is one scan's output.
type Result struct {
	Findings     []rules.Finding
	FilesScanned int
	RulesRun     int
	RulesSkipped []string // structural rule IDs with no registered analyzer yet
}

// Run scans Options.Root and returns every matching Finding.
func Run(opts Options) (*Result, error) {
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, err
	}

	active := filterRules(opts.Rules, opts)
	files, err := WalkFiles(root)
	if err != nil {
		return nil, err
	}

	result := &Result{FilesScanned: len(files), RulesRun: len(active)}

	var structuralRules []*rules.Rule
	for _, rule := range active {
		if rule.Type == rules.KindStructural {
			structuralRules = append(structuralRules, rule)
			continue
		}
		for _, rel := range files {
			content, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			if err != nil {
				continue
			}
			result.Findings = append(result.Findings, rules.Evaluate(rule, rel, content)...)
		}
	}

	for _, rule := range structuralRules {
		analyzer, ok := rules.AnalyzerFor(rule.ID)
		if !ok {
			// Not implemented yet in this phase of the build-out; recorded so
			// `vibecheck scan` can say so instead of silently under-reporting.
			result.RulesSkipped = append(result.RulesSkipped, rule.ID)
			continue
		}
		findings, err := analyzer.Analyze(rule, root, files)
		if err != nil {
			continue
		}
		result.Findings = append(result.Findings, findings...)
	}

	return result, nil
}

func filterRules(all []*rules.Rule, opts Options) []*rules.Rule {
	onlySet := toSet(opts.Only)
	skipSet := toSet(opts.Skip)

	var out []*rules.Rule
	for _, r := range all {
		if opts.MinSeverity != "" && !r.Severity.AtLeast(opts.MinSeverity) {
			continue
		}
		if len(onlySet) > 0 && !onlySet[r.Category] {
			continue
		}
		if skipSet[r.Category] {
			continue
		}
		out = append(out, r)
	}
	return out
}

func toSet(cats []rules.Category) map[rules.Category]bool {
	set := make(map[rules.Category]bool, len(cats))
	for _, c := range cats {
		set[c] = true
	}
	return set
}
