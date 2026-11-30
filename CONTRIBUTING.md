# Contributing to vibecheck

Most contributions are new rules, and most rules are a YAML entry — no Go
required. This doc covers the rule schema, when you need actual code instead,
and the ground rules for scope.

## Adding a regex-based rule (the common case)

Add an entry to the relevant file under `/rules/*.yaml` (or create a new file
— anything matching `rules/*.yaml` is loaded automatically):

```yaml
version: 1
rules:
  - id: my-provider-api-key       # unique, kebab-case, never reused
    description: "Short one-line summary shown in output"
    category: secrets            # see Categories below
    severity: critical           # critical | high | medium | low
    type: regex                  # regex | entropy | path | structural
    regex: '\bmyprov_[A-Za-z0-9]{32}\b'
    paths:                       # optional; omit to match every file
      include: ["**/*"]
      exclude: ["**/*.md", "**/node_modules/**"]
    require_any: []              # optional; rule only fires if ≥1 of these also matches the file
    require_none: []             # optional; rule never fires if any of these match the file
    why: >
      One or two sentences, no jargon: what can go wrong if this leaks, and
      to whom.
    fix: >
      Concrete steps: rotate/revoke, where the value should live instead
      (env var name if there's a convention), and any code change needed.
    references:                  # optional
      - https://provider.example/docs/keys
```

### Field reference

| Field | Required | Notes |
|---|---|---|
| `id` | yes | Unique across every rule file. The loader errors on duplicates. |
| `description` | yes | One line, shown next to every finding. |
| `category` | yes | One of: `secrets`, `supabase-firebase`, `auth`, `cors`, `debug`, `deps`, `weak-secret`, `upload`. This is what `--only`/`--skip` filter on. |
| `severity` | yes | `critical` \| `high` \| `medium` \| `low`. Filtered by `--severity`. |
| `type` | yes | `regex`, `entropy`, `path`, or `structural` — see below. |
| `regex` | for `regex`/`entropy` | Go (RE2) syntax. **Remember `(?m)` if you use `^`/`$`** — RE2 anchors match start/end of the whole file by default, not each line. If the regex has a capture group, entropy scoring and the redacted match shown in output key off the *first* group instead of the whole match — use this to exclude a fixed prefix like `sk-` or `="` from what gets entropy-checked. |
| `paths.include` / `paths.exclude` | no | [doublestar](https://github.com/bmatcuk/doublestar) glob patterns (`**` matches across directories), matched against the path relative to the scan root. Omitting `include` means "every file". |
| `entropy.enabled` / `min_bits` / `min_length` | for `type: entropy` | `min_bits` defaults to 3.5, `min_length` to 20. Use this only when no fixed provider pattern exists — it's noisier than a real signature match. |
| `require_any` / `require_none` | no | Extra regexes checked against the *whole file*, not per-match. Lets a plain regex rule stay context-aware (e.g. "only flag this pattern in files that also look like client components") without writing Go. |
| `why` / `fix` | yes | Plain language, no security jargon — the audience doesn't have a security background. `why` says what an attacker gains; `fix` says exactly what to do. |
| `references` | no | Links to the provider's own key-rotation docs, where they exist. |

### `type: path` — "this file shouldn't be committed at all"

For findings that don't need content inspection — a tracked `.env`, a GCP
service-account JSON, a `.pem` file — use `type: path` with no `regex`. It
produces exactly one finding per matching file:

```yaml
  - id: gcp-service-account-json
    category: secrets
    severity: critical
    type: path
    paths:
      include: ["**/*service-account*.json", "**/*firebase-adminsdk*.json"]
    why: >
      ...
    fix: >
      ...
```

### `type: structural` — when a regex genuinely isn't enough

Some findings need more than one file, or need to reason about code
structure rather than text. The canonical example is "a `service_role` key is
created in a server file and re-exported into a client component three imports
away" — no single-file regex can see that. Most "no auth check" cases do *not*
need this: `require_none` already handles "this file defines a write route and
mentions no auth call anywhere", which is how control group 3 works today.

For genuinely cross-file checks:

1. Add the YAML entry with `type: structural` and no `regex` — it still
   needs `id`/`description`/`category`/`severity`/`why`/`fix` so output stays
   consistent.
2. Implement `rules.Analyzer` in a new file under `internal/rules/` (e.g.
   `internal/rules/auth.go`), and register it in an `init()`:
   ```go
   func init() {
       RegisterAnalyzer("nextjs-api-route-missing-auth", authAnalyzer{})
   }
   ```
3. `Analyzer.Analyze(rule, root, files)` gets the whole file list the scanner
   already walked (pre-filtered by your rule's `paths`) and returns
   `[]Finding`. Keep false positives low — this control group's whole value
   proposition is trustworthy signal, not maximum recall.

## Categories

| Category | Control group |
|---|---|
| `secrets` | 1 — secret scanning |
| `supabase-firebase` | 2 — service-role key leakage |
| `auth` | 3 — missing auth checks |
| `cors` | 4 — CORS misconfiguration |
| `debug` | 5 — debug/admin exposure |
| `deps` | 6 — vulnerable dependencies (planned; no rules yet, needs network) |
| `weak-secret` | 7 — weak/default secrets |
| `upload` | 8 — unrestricted file upload |

## Testing a rule

Before anything else, confirm the rule loads and fires the way you expect:

```bash
go run ./cmd/vibecheck scan ./path/to/a/project/with/the/pattern
go run ./cmd/vibecheck rules list | grep your-rule-id
```

Then add tests. The suite already covers the schema end to end:

- `internal/rules/loader_test.go` compiles every shipped rule, so a broken
  regex or a missing `why`/`fix` fails `go test ./...` even without a test of
  your own.
- `internal/scanner/scanner_test.go` builds a small fixture project in a temp
  directory and asserts which rule IDs fire. Add a file to that fixture that
  contains your pattern, plus a plausible false positive (an `.env.example`
  with placeholders, a server-only file that legitimately uses the key, a
  README that quotes the pattern).
- `internal/rules/engine_test.go` is the place for engine behaviour
  (`require_any`, `require_none`, entropy thresholds, path filters).

A rule PR without at least one positive and one negative case will be sent
back. That is the whole quality bar, and it is what keeps a linter usable.

## Scope — please read before proposing a feature

vibecheck is deliberately 100% static and fully offline: it reads files and
prints findings, and makes no network calls at all. This is not
"phase 1 of a bigger dynamic scanner" — it's the whole design. PRs adding any
of the following will be declined regardless of how well-implemented they
are:

- Network requests to the scanned application (dynamic scanning, exploit
  execution, fuzzing)
- Sandbox/container orchestration
- Calls to any third-party service, including vulnerability databases
- A rule so broad it turns into a general-purpose linter — every rule needs a
  concrete `why`/`fix` a non-security engineer can act on, and a real
  false-positive budget in mind. Prefer fewer, higher-confidence rules per
  category over maximum coverage.

## PR checklist

- [ ] `go build ./... && go vet ./... && go test ./...` pass
- [ ] `gofmt -l .` is empty
- [ ] New rule includes `why` and `fix` in plain, non-jargon language
- [ ] Regex uses `(?m)` where you rely on `^`/`$` per-line
- [ ] You added a positive and a negative case to the scanner fixture
- [ ] You tried the rule against at least one real-looking false positive
- [ ] `severity` reflects actual impact if exploited, not "how easy to detect"
