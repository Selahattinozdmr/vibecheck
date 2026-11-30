package rules

import (
	"strings"
	"testing"
)

// awsExampleKey is the placeholder AWS used to publish in its own docs. It is
// assembled at run time on purpose: committed as one literal it is
// indistinguishable from a leaked key to any scanner — including this one.
const awsExampleKey = "AKIA" + "IOSFODNN7EXAMPLE"

func mustCompile(t *testing.T, raw RawRule) *Rule {
	t.Helper()
	if raw.Why == "" {
		raw.Why = "a reasonably long explanation of why this matters"
	}
	if raw.Fix == "" {
		raw.Fix = "a reasonably long explanation of how to fix this"
	}
	r, err := compile(raw, "test.yaml")
	if err != nil {
		t.Fatalf("compile(%q): %v", raw.ID, err)
	}
	return r
}

func TestPathMatches(t *testing.T) {
	tests := []struct {
		name  string
		paths PathFilter
		file  string
		want  bool
	}{
		{"no filter matches everything", PathFilter{}, "app/main.go", true},
		{"include glob matches", PathFilter{Include: []string{"**/*.ts"}}, "a/b/c.ts", true},
		{"include glob misses", PathFilter{Include: []string{"**/*.ts"}}, "a/b/c.py", false},
		{"exclude wins over include", PathFilter{Include: []string{"**/*.ts"}, Exclude: []string{"**/node_modules/**"}}, "node_modules/x.ts", false},
		{"dotfile matched by doublestar", PathFilter{Include: []string{"**/.env"}}, ".env", true},
		{"nested dotfile matched", PathFilter{Include: []string{"**/.env"}}, "app/.env", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := pathMatches(tc.paths, tc.file); got != tc.want {
				t.Errorf("pathMatches(%v, %q) = %v, want %v", tc.paths, tc.file, got, tc.want)
			}
		})
	}
}

func TestRedactKeepsOnlyEdges(t *testing.T) {
	got := Redact(awsExampleKey)
	if strings.Contains(got, "IOSFODNN7") {
		t.Fatalf("Redact() leaked the middle of the secret: %q", got)
	}
	if !strings.HasPrefix(got, "AKIA") || !strings.HasSuffix(got, "MPLE") {
		t.Fatalf("Redact() = %q, want first and last four characters kept", got)
	}
	if got := Redact("short"); got != "*****" {
		t.Fatalf("Redact(short) = %q, want all stars", got)
	}
}

func TestEvaluateFindsSecretAndReportsLine(t *testing.T) {
	r := mustCompile(t, RawRule{
		ID: "aws", Category: CategorySecrets, Severity: Critical,
		Type: KindRegex, Regex: `\bAKIA[0-9A-Z]{16}\b`,
	})
	src := "package main\n\nvar key = \"" + awsExampleKey + "\"\n"
	findings := Evaluate(r, "main.go", []byte(src))
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].Line != 3 {
		t.Errorf("line = %d, want 3", findings[0].Line)
	}
	if strings.Contains(findings[0].Match, "IOSFODNN") {
		t.Errorf("finding Match leaks the secret: %q", findings[0].Match)
	}
}

func TestEvaluateRespectsExclude(t *testing.T) {
	r := mustCompile(t, RawRule{
		ID: "aws", Category: CategorySecrets, Severity: Critical,
		Type: KindRegex, Regex: `\bAKIA[0-9A-Z]{16}\b`,
		Paths: PathFilter{Exclude: []string{"**/*.md"}},
	})
	if got := Evaluate(r, "README.md", []byte(awsExampleKey)); len(got) != 0 {
		t.Fatalf("got %d findings in excluded file, want 0", len(got))
	}
	if got := Evaluate(r, "main.go", []byte(awsExampleKey)); len(got) != 1 {
		t.Fatalf("got %d findings in included file, want 1", len(got))
	}
}

func TestEvaluateRequireAnyAndRequireNone(t *testing.T) {
	raw := RawRule{
		ID: "service-role", Category: CategorySupabase, Severity: Critical,
		Type: KindRegex, Regex: `(?i)service_role`,
		RequireAny:  []string{`^\s*['"]use client['"]`},
		RequireNone: []string{`// vibecheck-allow`},
	}
	r := mustCompile(t, raw)

	server := "const k = process.env.SUPABASE_SERVICE_ROLE_KEY\n"
	if got := Evaluate(r, "a.ts", []byte(server)); len(got) != 0 {
		t.Errorf("server file fired %d times, want 0", len(got))
	}

	client := "\"use client\"\nconst k = process.env.SUPABASE_SERVICE_ROLE_KEY\n"
	if got := Evaluate(r, "b.tsx", []byte(client)); len(got) != 1 {
		t.Errorf("client file fired %d times, want 1", len(got))
	}

	allowed := "\"use client\"\n// vibecheck-allow\nconst k = 'service_role'\n"
	if got := Evaluate(r, "c.tsx", []byte(allowed)); len(got) != 0 {
		t.Errorf("suppressed file fired %d times, want 0", len(got))
	}
}

func TestEvaluateEntropySkipsLowEntropyValues(t *testing.T) {
	r := mustCompile(t, RawRule{
		ID: "generic", Category: CategorySecrets, Severity: Medium,
		Type:    KindEntropy,
		Regex:   `(?i)(?:secret|token)\s*[:=]\s*["']([A-Za-z0-9+/_=-]{20,})["']`,
		Entropy: &EntropyConfig{Enabled: true, MinBits: 3.8, MinLength: 20},
	})

	repeated := "secret = \"aaaaaaaaaaaaaaaaaaaaaaaa\"\n"
	if got := Evaluate(r, "a.ts", []byte(repeated)); len(got) != 0 {
		t.Errorf("low-entropy value fired %d times, want 0", len(got))
	}

	random := "secret = \"Xk9_Qm2Lp8Vz3Rt7Wb1Nc6Yh\"\n"
	if got := Evaluate(r, "a.ts", []byte(random)); len(got) != 1 {
		t.Errorf("high-entropy value fired %d times, want 1", len(got))
	}
}

func TestEvaluatePathKind(t *testing.T) {
	r := mustCompile(t, RawRule{
		ID: "env-file", Category: CategorySecrets, Severity: High,
		Type:  KindPath,
		Paths: PathFilter{Include: []string{"**/.env"}, Exclude: []string{"**/.env.example"}},
	})
	if got := Evaluate(r, ".env", nil); len(got) != 1 {
		t.Errorf(".env: got %d findings, want 1", len(got))
	}
	if got := Evaluate(r, "web/app/.env", nil); len(got) != 1 {
		t.Errorf("web/app/.env: got %d findings, want 1", len(got))
	}
	if got := Evaluate(r, ".env.example", nil); len(got) != 0 {
		t.Errorf(".env.example: got %d findings, want 0", len(got))
	}
}

func TestSeverityAtLeast(t *testing.T) {
	if !Critical.AtLeast(High) {
		t.Error("critical should be at least high")
	}
	if Medium.AtLeast(High) {
		t.Error("medium should not be at least high")
	}
	if High.AtLeast(High) != true {
		t.Error("high should be at least high")
	}
}
