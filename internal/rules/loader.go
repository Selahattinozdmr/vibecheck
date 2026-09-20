package rules

import (
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	vibecheck "github.com/Selahattinozdmr/vibecheck"
)

// LoadDefault compiles every rule bundled with the binary, embedded from
// rules/*.yaml at the repo root (see /embed.go).
func LoadDefault() ([]*Rule, error) {
	return loadFS(vibecheck.DefaultRules, "rules")
}

// LoadDir compiles every *.yaml/*.yml file in dir, in addition to (or instead
// of) the defaults. Used for `--rules-dir` style extension in later phases.
func LoadDir(dir string) ([]*Rule, error) {
	return loadFS(os.DirFS(dir), ".")
}

func loadFS(fsys fs.FS, root string) ([]*Rule, error) {
	var out []*Rule

	err := fs.WalkDir(fsys, root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
			return nil
		}

		data, err := fs.ReadFile(fsys, path)
		if err != nil {
			return fmt.Errorf("reading %s: %w", path, err)
		}

		var file RuleFile
		if err := yaml.Unmarshal(data, &file); err != nil {
			return fmt.Errorf("parsing %s: %w", path, err)
		}

		for _, raw := range file.Rules {
			rule, err := compile(raw, path)
			if err != nil {
				return fmt.Errorf("rule %q in %s: %w", raw.ID, path, err)
			}
			out = append(out, rule)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	if err := checkDuplicateIDs(out); err != nil {
		return nil, err
	}
	return out, nil
}

func compile(raw RawRule, sourceFile string) (*Rule, error) {
	if raw.ID == "" {
		return nil, fmt.Errorf("missing id")
	}
	if !raw.Severity.Valid() {
		return nil, fmt.Errorf("invalid severity %q (want critical/high/medium/low)", raw.Severity)
	}
	if raw.Type == "" {
		raw.Type = KindRegex
	}
	if raw.Why == "" || raw.Fix == "" {
		return nil, fmt.Errorf("rules must explain both why it matters and how to fix it (why/fix)")
	}

	rule := &Rule{
		ID:          raw.ID,
		Description: raw.Description,
		Category:    raw.Category,
		Severity:    raw.Severity,
		Type:        raw.Type,
		Paths:       raw.Paths,
		Entropy:     raw.Entropy,
		Why:         raw.Why,
		Fix:         raw.Fix,
		References:  raw.References,
		SourceFile:  sourceFile,
	}

	if raw.Type == KindRegex || raw.Type == KindEntropy {
		if raw.Regex == "" {
			return nil, fmt.Errorf("type %q requires a regex", raw.Type)
		}
		re, err := regexp.Compile(raw.Regex)
		if err != nil {
			return nil, fmt.Errorf("bad regex: %w", err)
		}
		rule.Regex = re
	}

	if raw.Type == KindPath && len(raw.Paths.Include) == 0 {
		return nil, fmt.Errorf("type path requires paths.include")
	}

	if raw.Type == KindEntropy && (raw.Entropy == nil || !raw.Entropy.Enabled) {
		return nil, fmt.Errorf("type entropy requires entropy.enabled: true")
	}

	for _, pattern := range raw.RequireAny {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("bad require_any pattern %q: %w", pattern, err)
		}
		rule.RequireAny = append(rule.RequireAny, re)
	}
	for _, pattern := range raw.RequireNone {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("bad require_none pattern %q: %w", pattern, err)
		}
		rule.RequireNone = append(rule.RequireNone, re)
	}

	return rule, nil
}

func checkDuplicateIDs(rules []*Rule) error {
	seen := make(map[string]string, len(rules))
	for _, r := range rules {
		if prev, ok := seen[r.ID]; ok {
			return fmt.Errorf("duplicate rule id %q in %s (already defined in %s)", r.ID, r.SourceFile, prev)
		}
		seen[r.ID] = r.SourceFile
	}
	return nil
}
