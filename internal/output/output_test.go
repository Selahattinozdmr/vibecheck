package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Selahattinozdmr/vibecheck/internal/rules"
	"github.com/Selahattinozdmr/vibecheck/internal/scanner"
)

func sampleResult() *scanner.Result {
	return &scanner.Result{
		FilesScanned: 3,
		RulesRun:     41,
		Findings: []rules.Finding{
			{
				RuleID:      "supabase-service-role-key-in-client-code",
				Description: "Supabase service_role key referenced in client-reachable code",
				Category:    rules.CategorySupabase,
				Severity:    rules.Critical,
				File:        "app/page.tsx",
				Line:        4,
				Column:      13,
				Match:       "serv************role",
				Why:         "the key bypasses row level security",
				Fix:         "move it to a server action",
				References:  []string{"https://supabase.com/docs/guides/api/api-keys"},
			},
		},
	}
}

func TestWriteTerminal(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, Terminal, sampleResult()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"app/page.tsx", "CRITICAL", "supabase-service-role-key-in-client-code", "1 issue(s) found"} {
		if !strings.Contains(out, want) {
			t.Errorf("terminal output missing %q:\n%s", want, out)
		}
	}
}

func TestWriteTerminalCleanScan(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, Terminal, &scanner.Result{FilesScanned: 12, RulesRun: 41}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "No issues found") {
		t.Errorf("clean scan output = %q", buf.String())
	}
}

func TestWriteJSONIsValid(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, JSON, sampleResult()); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("JSON output does not parse: %v", err)
	}
	if decoded["findings"] == nil {
		t.Errorf("JSON output has no findings key: %v", decoded)
	}
}

func TestWriteSARIFIsValid(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, SARIF, sampleResult()); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("SARIF output does not parse: %v", err)
	}
	if log.Version != "2.1.0" {
		t.Errorf("SARIF version = %q, want 2.1.0", log.Version)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 {
		t.Fatalf("SARIF runs/results = %+v, want one of each", log.Runs)
	}
	if got := log.Runs[0].Results[0].Level; got != "error" {
		t.Errorf("critical finding level = %q, want error", got)
	}
}

func TestWriteRejectsUnknownFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, Format("xml"), sampleResult()); err == nil {
		t.Fatal("expected an error for an unknown format")
	}
}

func TestWriteTerminalShort(t *testing.T) {
	Short = true
	defer func() { Short = false }()

	var buf bytes.Buffer
	if err := Write(&buf, Terminal, sampleResult()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "Why:") {
		t.Errorf("--short output still prints why/fix blocks:\n%s", out)
	}
	if !strings.Contains(out, "app/page.tsx:4") {
		t.Errorf("--short output is missing file:line:\n%s", out)
	}
	if got := strings.Count(out, "supabase-service-role-key-in-client-code"); got != 1 {
		t.Errorf("--short output mentions the rule %d times, want 1:\n%s", got, out)
	}
}
