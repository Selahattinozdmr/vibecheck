// Command vibecheck is a static, offline security scanner for the stack
// typical "vibe coding" projects use (Next.js/React, Supabase/Firebase,
// Vercel, Stripe, Express, Django/Flask, Go). See /README.md.
package main

import (
	"fmt"
	"os"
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
		Use:           "vibecheck",
		Short:         "Static security scanner for vibe-coded apps",
		Version:       version.Version,
		SilenceUsage:  true,
		SilenceErrors: false,
	}
	root.AddCommand(newScanCmd())
	return root
}

func newScanCmd() *cobra.Command {
	var (
		format   string
		severity string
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

			if err := output.Write(os.Stdout, output.Format(format), result); err != nil {
				return err
			}

			if len(result.Findings) > 0 {
				os.Exit(1)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "terminal", "output format: terminal, json, sarif")
	cmd.Flags().StringVar(&severity, "severity", "", "minimum severity to report: critical, high, medium, low")
	cmd.Flags().StringSliceVar(&skip, "skip", nil, "comma-separated control groups to skip, e.g. deps")
	cmd.Flags().StringSliceVar(&only, "only", nil, "comma-separated control groups to run exclusively, e.g. secrets,auth")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "additional directory of *.yaml rule files to load alongside the defaults")

	return cmd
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
