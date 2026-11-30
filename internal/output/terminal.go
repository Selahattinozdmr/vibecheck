package output

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Selahattinozdmr/vibecheck/internal/rules"
	"github.com/Selahattinozdmr/vibecheck/internal/scanner"
)

// Color controls whether terminal output is styled with ANSI escapes. It is
// set by the CLI from --no-color, the NO_COLOR environment variable, and
// whether stdout is a terminal.
var Color = true

// Short prints one line per finding instead of the full why/fix block. Useful
// for big repos, CI logs, and screenshots.
var Short = false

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

// paint wraps s in an ANSI code unless colour output is disabled, so the same
// formatting code produces clean logs in CI and on a pipe.
func paint(code, s string) string {
	if !Color {
		return s
	}
	return code + s + ansiReset
}

func writeTerminal(w io.Writer, result *scanner.Result) error {
	if len(result.Findings) == 0 {
		fmt.Fprintf(w, "%s No issues found (%d files scanned, %d rules run)\n",
			paint(ansiCyan, "✓"), result.FilesScanned, result.RulesRun)
		return nil
	}

	counts := map[rules.Severity]int{}
	for _, f := range result.Findings {
		counts[f.Severity]++
	}

	if Short {
		writeShortRows(w, result.Findings)
	} else {
		writeDetailed(w, result.Findings)
	}

	parts := make([]string, 0, 4)
	for _, sev := range severityOrder {
		if n := counts[sev]; n > 0 {
			parts = append(parts, paint(severityColor[sev], fmt.Sprintf("%d %s", n, sev)))
		}
	}
	summary := fmt.Sprintf("%d issue(s) found", len(result.Findings))
	if len(parts) > 0 {
		summary += " — " + strings.Join(parts, ", ")
	}
	fmt.Fprintln(w, paint(ansiBold, summary))

	if len(result.RulesSkipped) > 0 {
		fmt.Fprintf(w, "%s\n", paint(ansiGray, fmt.Sprintf(
			"(%d structural rule(s) not yet implemented, skipped: %v)",
			len(result.RulesSkipped), result.RulesSkipped)))
	}
	return nil
}

// writeShortRows prints one aligned line per finding, columns sized across the
// whole result rather than per file.
func writeShortRows(w io.Writer, findings []rules.Finding) {
	type row struct {
		loc  string
		sev  string
		rule string
		desc string
		s    rules.Severity
	}

	sorted := make([]rules.Finding, len(findings))
	copy(sorted, findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].File != sorted[j].File {
			return sorted[i].File < sorted[j].File
		}
		return sorted[i].Line < sorted[j].Line
	})

	rows := make([]row, 0, len(sorted))
	locWidth, sevWidth := 0, 0
	for _, f := range sorted {
		r := row{
			loc:  fmt.Sprintf("%s:%d", f.File, f.Line),
			sev:  "[" + severityLabel(f.Severity) + "]",
			rule: f.RuleID,
			desc: f.Description,
			s:    f.Severity,
		}
		locWidth = max(locWidth, len(r.loc))
		sevWidth = max(sevWidth, len(r.sev))
		rows = append(rows, r)
	}

	for _, r := range rows {
		// Colour codes must come after padding, otherwise the invisible escape
		// bytes count towards the column width and everything shifts.
		loc := r.loc + strings.Repeat(" ", locWidth-len(r.loc))
		sev := r.sev + strings.Repeat(" ", sevWidth-len(r.sev))
		fmt.Fprintf(w, "%s  %s  %s  %s\n", loc, paint(severityColor[r.s], sev), r.rule, r.desc)
	}
}

// writeDetailed groups findings by file and prints the why/fix block for each.
func writeDetailed(w io.Writer, findings []rules.Finding) {
	byFile := make(map[string][]rules.Finding, len(findings))
	for _, f := range findings {
		byFile[f.File] = append(byFile[f.File], f)
	}

	files := make([]string, 0, len(byFile))
	for f := range byFile {
		files = append(files, f)
	}
	sort.Strings(files)

	for _, file := range files {
		group := byFile[file]
		sort.Slice(group, func(i, j int) bool { return group[i].Line < group[j].Line })

		fmt.Fprintln(w, paint(ansiBold, file))
		for _, f := range group {
			fmt.Fprintf(w, "  %s %s:%d  %s\n",
				paint(severityColor[f.Severity], "["+severityLabel(f.Severity)+"]"),
				f.RuleID, f.Line, f.Description)
			fmt.Fprintf(w, "    %s %s\n", paint(ansiGray, "Why:"), f.Why)
			fmt.Fprintf(w, "    %s %s\n", paint(ansiGray, "Fix:"), f.Fix)
		}
		fmt.Fprintln(w)
	}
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
