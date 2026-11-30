package rules

import (
	"strings"
	"testing"
)

func TestLoadDefaultCompilesEveryShippedRule(t *testing.T) {
	all, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault() error = %v", err)
	}
	if got, want := len(all), 40; got < want {
		t.Fatalf("LoadDefault() returned %d rules, want at least %d — did a rule file fail to load?", got, want)
	}

	categories := map[Category]bool{}
	for _, r := range all {
		categories[r.Category] = true

		if r.Why == "" || r.Fix == "" {
			t.Errorf("%s: missing why/fix", r.ID)
		}
		if !r.Severity.Valid() {
			t.Errorf("%s: invalid severity %q", r.ID, r.Severity)
		}
		if strings.ToLower(r.ID) != r.ID || strings.ContainsAny(r.ID, " _") {
			t.Errorf("%s: id must be lowercase kebab-case", r.ID)
		}
		if r.Description == "" {
			t.Errorf("%s: missing description", r.ID)
		}
		if r.Type == KindRegex || r.Type == KindEntropy {
			if r.Regex == nil {
				t.Errorf("%s: regex rule with no compiled pattern", r.ID)
			}
		}
	}

	// The scanner advertises every branch of Category in its help text; a
	// control group with no rules would silently do nothing.
	for _, want := range []Category{
		CategorySecrets, CategorySupabase, CategoryAuth,
		CategoryCORS, CategoryDebug, CategoryWeakSecret, CategoryUpload,
	} {
		if !categories[want] {
			t.Errorf("no rules for control group %q", want)
		}
	}
}

func TestRuleIDsAreUnique(t *testing.T) {
	all, err := LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range all {
		if seen[r.ID] {
			t.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
	}
}

func TestEveryRuleExplainsWhyAndFixInPlainLanguage(t *testing.T) {
	all, err := LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range all {
		if len(strings.Fields(r.Why)) < 10 {
			t.Errorf("%s: why is too short to be useful (%q)", r.ID, r.Why)
		}
		if len(strings.Fields(r.Fix)) < 10 {
			t.Errorf("%s: fix is too short to be actionable (%q)", r.ID, r.Fix)
		}
	}
}
