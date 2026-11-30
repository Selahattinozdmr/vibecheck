// Command vibecheck is a static, offline security scanner for the stack
// typical "vibe coding" projects use (Next.js/React, Supabase/Firebase,
// Vercel, Stripe, Express, Django/Flask, Go). See /README.md.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Selahattinozdmr/vibecheck/internal/output"
	"github.com/Selahattinozdmr/vibecheck/internal/rules"
	"github.com/Selahattinozdmr/vibecheck/internal/scanner"
	"github.com/Selahattinozdmr/vibecheck/internal/version"
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "vibecheck",
		Short: "Static security scanner for vibe-coded apps",
		Long: "vibecheck reads your source code and reports the security mistakes that\n" +
			"AI coding tools keep shipping: leaked API keys, Supabase service_role keys in\n" +
			"client bundles, write routes with no auth check, wildcard CORS, debug mode in\n" +
			"production, and unrestricted uploads.\n\n" +
			"Entirely offline, no containers, no exploits, no network calls.",
		Version:      version.Version,
		SilenceUsage: true,
	}
	root.AddCommand(newScanCmd())
	root.AddCommand(newRulesCmd())
	return root
}

func newScanCmd() *cobra.Command {
	var (
		format   string
		severity string
		failOn   string
		outPath  string
		noColor  bool
		short    bool
		skip     []string
		only     []string
		rulesDir string
	)

	cmd := &cobra.Command{
		Use:   "scan [path]",
		Short: "Scan a project for committed secrets, misconfigurations, and missing auth checks",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			root := "."
			if len(args) == 1 {
				root = args[0]
			}

			allRules, err := rules.LoadDefault()
			if err != nil {
				return fmt.Errorf("loading rules: %w", err)
			}
			if rulesDir != "" {
				extra, err := rules.LoadDir(rulesDir)
				if err != nil {
					return fmt.Errorf("loading rules from %s: %w", rulesDir, err)
				}
				allRules = append(allRules, extra...)
			}

			output.Color = colorEnabled(noColor) && outPath == ""
			output.Short = short

			minSeverity, err := parseSeverity(severity)
			if err != nil {
				return err
			}
			skipCats, err := parseCategories(skip)
			if err != nil {
				return err
			}
			onlyCats, err := parseCategories(only)
			if err != nil {
				return err
			}

			result, err := scanner.Run(scanner.Options{
				Root:        root,
				Rules:       allRules,
				MinSeverity: minSeverity,
				Only:        onlyCats,
				Skip:        skipCats,
			})
			if err != nil {
				return fmt.Errorf("scanning %s: %w", root, err)
			}

			w := io.Writer(os.Stdout)
			if outPath != "" {
				f, err := os.Create(outPath)
				if err != nil {
					return fmt.Errorf("creating %s: %w", outPath, err)
				}
				w = f
				defer f.Close()
			}

			if err := output.Write(w, output.Format(format), result); err != nil {
				return err
			}

			// When writing to a file the human-facing summary would otherwise
			// be invisible in CI logs, so echo a one-liner to stdout.
			if outPath != "" {
				fmt.Fprintf(os.Stdout, "%d issue(s) written to %s\n", len(result.Findings), outPath)
			}

			threshold, err := parseFailOn(failOn)
			if err != nil {
				return err
			}
			if hasFailingFinding(result.Findings, threshold) {
				os.Exit(1)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "terminal", "output format: terminal, json, sarif")
	cmd.Flags().StringVar(&severity, "severity", "", "minimum severity to report: critical, high, medium, low")
	cmd.Flags().StringVar(&failOn, "fail-on", "any", "exit non-zero at this threshold: never, any, critical, high, medium, low")
	cmd.Flags().StringVarP(&outPath, "output", "o", "", "write findings to this file instead of stdout")
	cmd.Flags().BoolVar(&noColor, "no-color", false, "disable ANSI colors (also honours NO_COLOR)")
	cmd.Flags().BoolVar(&short, "short", false, "print one line per finding instead of the full why/fix block")
	cmd.Flags().StringSliceVar(&skip, "skip", nil, "comma-separated control groups to skip, e.g. debug,upload")
	cmd.Flags().StringSliceVar(&only, "only", nil, "comma-separated control groups to run exclusively, e.g. secrets,auth")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "additional directory of *.yaml rule files to load alongside the defaults")

	return cmd
}

// colorEnabled reports whether ANSI styling should be used. Colour is off when
// explicitly disabled, when NO_COLOR is set (https://no-color.org), and when
// stdout is not a terminal (pipes, CI logs, file redirects).
func colorEnabled(disabled bool) bool {
	if disabled {
		return false
	}
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// failConfig encodes when a scan should exit non-zero. "never" and "any" are
// the two extremes; a severity value means "at or above this severity".
type failConfig struct {
	enabled bool
	any     bool
	min     rules.Severity
}

func parseFailOn(s string) (failConfig, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "never", "none":
		return failConfig{}, nil
	case "", "any", "all":
		return failConfig{enabled: true, any: true}, nil
	}
	sev := rules.Severity(strings.ToLower(strings.TrimSpace(s)))
	if !sev.Valid() {
		return failConfig{}, fmt.Errorf("invalid --fail-on %q (want never, any, critical, high, medium, or low)", s)
	}
	return failConfig{enabled: true, min: sev}, nil
}

// hasFailingFinding reports whether findings cross the configured threshold.
func hasFailingFinding(findings []rules.Finding, cfg failConfig) bool {
	if len(findings) == 0 || !cfg.enabled {
		return false
	}
	if cfg.any {
		return true
	}
	for _, f := range findings {
		if f.Severity.AtLeast(cfg.min) {
			return true
		}
	}
	return false
}

func parseSeverity(s string) (rules.Severity, error) {
	if s == "" {
		return "", nil
	}
	sev := rules.Severity(strings.ToLower(s))
	if !sev.Valid() {
		return "", fmt.Errorf("invalid --severity %q (want critical, high, medium, or low)", s)
	}
	return sev, nil
}

func parseCategories(values []string) ([]rules.Category, error) {
	if len(values) == 0 {
		return nil, nil
	}
	valid := map[rules.Category]bool{
		rules.CategorySecrets:    true,
		rules.CategorySupabase:   true,
		rules.CategoryAuth:       true,
		rules.CategoryCORS:       true,
		rules.CategoryDebug:      true,
		rules.CategoryDeps:       true,
		rules.CategoryWeakSecret: true,
		rules.CategoryUpload:     true,
	}
	out := make([]rules.Category, 0, len(values))
	for _, v := range values {
		cat := rules.Category(strings.ToLower(strings.TrimSpace(v)))
		if !valid[cat] {
			return nil, fmt.Errorf("unknown control group %q", v)
		}
		out = append(out, cat)
	}
	return out, nil
}

type ruleListEntry struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Type        string `json:"type"`
	Description string `json:"description"`
	SourceFile  string `json:"source_file"`
}

func newRulesCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Inspect the bundled rule set",
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List every bundled rule as a markdown table (or --json)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			all, err := rules.LoadDefault()
			if err != nil {
				return err
			}
			sort.Slice(all, func(i, j int) bool {
				if all[i].Category != all[j].Category {
					return all[i].Category < all[j].Category
				}
				return all[i].ID < all[j].ID
			})

			if asJSON {
				entries := make([]ruleListEntry, 0, len(all))
				for _, r := range all {
					entries = append(entries, ruleListEntry{
						ID:          r.ID,
						Category:    string(r.Category),
						Severity:    string(r.Severity),
						Type:        string(r.Type),
						Description: r.Description,
						SourceFile:  r.SourceFile,
					})
				}
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(entries)
			}

			fmt.Fprintf(os.Stdout, "| Rule | Control group | Severity | Checks |\n")
			fmt.Fprintf(os.Stdout, "|---|---|---|---|\n")
			for _, r := range all {
				fmt.Fprintf(os.Stdout, "| `%s` | %s | %s | %s |\n",
					r.ID, r.Category, r.Severity, r.Description)
			}
			fmt.Fprintf(os.Stdout, "\n%d rules across %d control groups.\n",
				len(all), countCategories(all))
			return nil
		},
	}
	list.Flags().BoolVar(&asJSON, "json", false, "emit JSON instead of a markdown table")
	cmd.AddCommand(list)
	return cmd
}

func countCategories(all []*rules.Rule) int {
	seen := map[rules.Category]struct{}{}
	for _, r := range all {
		seen[r.Category] = struct{}{}
	}
	return len(seen)
}
