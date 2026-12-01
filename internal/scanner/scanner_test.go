package scanner

import (
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/Selahattinozdmr/vibecheck/internal/rules"
)

// writeProject materialises a small "vibe-coded app" on disk so the scanner
// runs against realistic files and a realistic directory layout, not mocks.
func writeProject(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func ruleIDs(findings []rules.Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			out = append(out, f.RuleID)
		}
	}
	sort.Strings(out)
	return out
}

func TestRunFindsTheClassicVibeCodingMistakes(t *testing.T) {
	root := writeProject(t, map[string]string{
		// service_role key shipped to a client component
		"app/dashboard/page.tsx": `"use client";
const supabase = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);
`,
		// a tracked .env. The key is assembled from parts so this file is not
		// itself a block of scanner-triggering text.
		".env": "STRIPE_SECRET=" + "sk_live_" + "abcd1234efgh5678ijkl" + "\n",
		// a write route with no auth call anywhere in the file
		"app/api/users/route.ts": `export async function POST(req: Request) {
  await db.user.create({ data: await req.json() });
  return Response.json({ ok: true });
}
`,
		// source maps on in production
		"next.config.js": `module.exports = { productionBrowserSourceMaps: true };
`,
		// debug route committed
		"app/api/debug/env/route.ts": `export async function GET() { return Response.json(process.env); }
`,
		// Firebase rules wide open, in the parenthesised spelling
		"firestore.rules": `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /orders/{orderId} {
      allow read, write: if (true);
    }
  }
}
`,
		// a clean file that must not produce findings
		"lib/util.ts": `export const add = (a: number, b: number) => a + b;
`,
	})

	all, err := rules.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}

	res, err := Run(Options{Root: root, Rules: all})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"committed-env-file",
		"debug-route-committed",
		"firestore-rules-open",
		"nextjs-production-source-maps",
		"nextjs-route-no-auth-check",
		"stripe-live-secret-key",
		"supabase-service-role-key-in-client-code",
	}
	got := ruleIDs(res.Findings)

	for _, w := range want {
		found := false
		for _, g := range got {
			if g == w {
				found = true
			}
		}
		if !found {
			t.Errorf("expected rule %q to fire; got %v", w, got)
		}
	}
	for _, f := range res.Findings {
		if f.File == "lib/util.ts" {
			t.Errorf("clean file produced a finding: %s (%s)", f.RuleID, f.Description)
		}
	}
}

func TestRunFiltersBySeverityAndCategory(t *testing.T) {
	root := writeProject(t, map[string]string{
		".env":                    "TOKEN=abc\n",
		"next.config.js":          `module.exports = { productionBrowserSourceMaps: true };` + "\n",
		"app/api/users/route.ts":  "export async function POST(req: Request) { return Response.json({}); }\n",
		"app/api/health/route.ts": "export async function GET() { return Response.json({ ok: true }); }\n",
	})
	all, _ := rules.LoadDefault()

	t.Run("severity floor", func(t *testing.T) {
		res, err := Run(Options{Root: root, Rules: all, MinSeverity: rules.Critical})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range res.Findings {
			if !f.Severity.AtLeast(rules.Critical) {
				t.Errorf("severity filter let through %s (%s)", f.RuleID, f.Severity)
			}
		}
	})

	t.Run("only debug", func(t *testing.T) {
		res, err := Run(Options{Root: root, Rules: all, Only: []rules.Category{rules.CategoryDebug}})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) == 0 {
			t.Fatal("expected at least one debug finding")
		}
		for _, f := range res.Findings {
			if f.Category != rules.CategoryDebug {
				t.Errorf("--only debug returned %s from %s", f.RuleID, f.Category)
			}
		}
	})

	t.Run("skip debug", func(t *testing.T) {
		res, err := Run(Options{Root: root, Rules: all, Skip: []rules.Category{rules.CategoryDebug}})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range res.Findings {
			if f.Category == rules.CategoryDebug {
				t.Errorf("--skip debug still returned %s", f.RuleID)
			}
		}
	})
}

func TestWalkSkipsDependencyTreesAndBinaries(t *testing.T) {
	root := writeProject(t, map[string]string{
		"node_modules/evil/index.js": "const x = 1;\n",
		"dist/bundle.js":             "const x = 1;\n",
		"src/main.ts":                "const x = 1;\n",
	})
	files, err := WalkFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f == "node_modules/evil/index.js" || f == "dist/bundle.js" {
			t.Errorf("WalkFiles returned excluded path %q", f)
		}
	}
	if len(files) != 1 || files[0] != "src/main.ts" {
		t.Fatalf("WalkFiles = %v, want [src/main.ts]", files)
	}
}
