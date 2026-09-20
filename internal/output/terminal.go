package output

import (
	"fmt"
	"io"
	"sort"

	"github.com/Selahattinozdmr/vibecheck/internal/rules"
	"github.com/Selahattinozdmr/vibecheck/internal/scanner"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiRed    = "\033[31m"
	ansiOrange = "\033[38;5;208m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
	ansiGray   = "\033[90m"
)

var severityOrder = []rules.Severity{rules.Critical, rules.High, rules.Medium, rules.Low}

var severityColor = map[rules.Severity]string{
	rules.Critical: ansiRed,
	rules.High:     ansiOrange,
	rules.Medium:   ansiYellow,
	rules.Low:      ansiCyan,
}

func writeTerminal(w io.Writer, result *scanner.Result) error {
	if len(result.Findings) == 0 {
		fmt.Fprintf(w, "✓ No issues found (%d files scanned, %d rules run)\n",
			result.FilesScanned, result.RulesRun)
		return nil
	}

	byFile := make(map[string][]rules.Finding)
	for _, f := range result.Findings {
		byFile[f.File] = append(byFile[f.File], f)
	}
	files := make([]string, 0, len(byFile))
	for f := range byFile {
		files = append(files, f)
	}
	sort.Strings(files)

	counts := map[rules.Severity]int{}
	for _, file := range files {
		findings := byFile[file]
		sort.Slice(findings, func(i, j int) bool { return findings[i].Line < findings[j].Line })

		fmt.Fprintf(w, "%s%s%s\n", ansiBold, file, ansiReset)
		for _, f := range findings {
			counts[f.Severity]++
			color := severityColor[f.Severity]
			fmt.Fprintf(w, "  %s[%s]%s %s:%d  %s\n",
				color, severityLabel(f.Severity), ansiReset, f.RuleID, f.Line, f.Description)
			fmt.Fprintf(w, "    %sWhy:%s %s\n", ansiGray, ansiReset, f.Why)
			fmt.Fprintf(w, "    %sFix:%s %s\n", ansiGray, ansiReset, f.Fix)
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "%s%d issue(s) found%s across %d file(s) — ", ansiBold, len(result.Findings), ansiReset, len(files))
	parts := make([]string, 0, 4)
	for _, sev := range severityOrder {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s%d %s%s", severityColor[sev], n, sev, ansiReset))
		}
	}
	for i, p := range parts {
		if i > 0 {
			fmt.Fprint(w, ", ")
		}
		fmt.Fprint(w, p)
	}
	fmt.Fprintln(w)

	if len(result.RulesSkipped) > 0 {
		fmt.Fprintf(w, "%s(%d structural rule(s) not yet implemented, skipped: %v)%s\n",
			ansiGray, len(result.RulesSkipped), result.RulesSkipped, ansiReset)
	}
	return nil
}

func severityLabel(s rules.Severity) string {
	switch s {
	case rules.Critical:
		return "CRITICAL"
	case rules.High:
		return "HIGH"
	case rules.Medium:
		return "MEDIUM"
	default:
		return "LOW"
	}
}
