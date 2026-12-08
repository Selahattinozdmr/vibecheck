# vibecheck

**A static, offline security scanner for apps built with AI coding tools.**

[![ci](https://github.com/Selahattinozdmr/vibecheck/actions/workflows/ci.yml/badge.svg)](https://github.com/Selahattinozdmr/vibecheck/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/Selahattinozdmr/vibecheck)](https://github.com/Selahattinozdmr/vibecheck/releases)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![rules](https://img.shields.io/badge/rules-41-informational)](RULES.md)

Cursor, Lovable, v0, Replit Agent, and bolt.new can ship a working app in an
afternoon — but "working" and "not leaking your database to the entire
internet" are different bars. vibecheck checks for the mistakes that keep
showing up in AI-generated Next.js/Supabase/Stripe apps: `service_role` keys
shipped to the browser, write routes with no auth check, wildcard CORS,
committed `.env` files, and `DEBUG = True` in production.

It is a single binary that reads your source code and tells you what is wrong
in plain language. No containers, no exploits, no network calls — not even a
telemetry ping.

## Demo

```console
$ vibecheck scan . --short
.env:1                     [CRITICAL]  stripe-live-secret-key                       Stripe live secret key found in source
.env:1                     [HIGH]      committed-env-file                            A .env file is tracked in the repo
app/api/orders/route.ts:1  [HIGH]      nextjs-route-no-auth-check                    Next.js route handler writes data with no auth check in the file
app/dashboard/page.tsx:7   [CRITICAL]  supabase-service-role-key-in-client-code      Supabase service_role key referenced in client-reachable code
app/dashboard/page.tsx:7   [HIGH]      next-public-server-secret                     Server-only secret exposed through a NEXT_PUBLIC_ variable
5 issue(s) found — 2 critical, 3 high
```

Drop `--short` and every finding also prints a **why** (what an attacker gains)
and a **fix** (the exact code or setting to change), so the output can be pasted
into a PR review or handed to whoever wrote the code.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/Selahattinozdmr/vibecheck/main/install.sh | sh
```

```bash
go install github.com/Selahattinozdmr/vibecheck/cmd/vibecheck@latest
```

Prebuilt binaries for macOS and Linux (amd64/arm64) are on the
[releases page](https://github.com/Selahattinozdmr/vibecheck/releases), with a
`checksums.txt` the installer verifies.

## Usage

```bash
vibecheck scan .                          # everything
vibecheck scan . --short                  # one line per finding
vibecheck scan . --severity high          # only high and critical
vibecheck scan . --only secrets,auth      # just these control groups
vibecheck scan . --skip debug,upload      # everything else
vibecheck scan . --format json            # for scripting
vibecheck scan . --format sarif -o out.sarif   # for GitHub Code Scanning
vibecheck rules list                      # the full rule table
vibecheck scan . --fail-on never          # never exit non-zero (CI uploads SARIF)
```

Exit codes: `0` clean (or below `--fail-on`), `1` findings crossed the
threshold, `2` the scan itself failed. `--fail-on` defaults to `any`, so
`vibecheck scan .` in a script is a usable pre-commit gate.

## What it checks

41 rules across 7 control groups. The full table, with every rule's severity
and what it matches, is in [RULES.md](RULES.md).

| # | Control group | Rules | Examples |
|---|---|---|---|
| 1 | **secrets** | 20 | OpenAI/Anthropic/Stripe/AWS/GCP/GitHub/npm/Slack/SendGrid/Twilio keys, private keys, committed `.env` files, DB URLs with a plaintext password, generic high-entropy values |
| 2 | **supabase-firebase** | 5 | `service_role` in `"use client"` code, `sb_secret_` literals, `NEXT_PUBLIC_*SERVICE_ROLE`, `allow read, write: if true` in Firestore/Storage rules |
| 3 | **auth** | 3 | a Next.js/Express write route in a file with no auth call, `jwt.decode()` without `jwt.verify()` |
| 4 | **cors** | 3 | wildcard or reflected origin with `credentials: true`, `Access-Control-Allow-Origin: *` |
| 5 | **debug** | 5 | `DEBUG = True`, `app.run(debug=True)`, shipped source maps, GraphQL introspection, committed `/api/debug` routes |
| 6 | **weak-secret** | 3 | placeholder secrets, JWT secrets under 16 bytes, default admin credentials |
| 7 | **upload** | 2 | `multer` with no `limits`, upload handlers with no MIME check |

Two design rules keep the noise down:

- **Provider formats, not guesses.** Most secrets rules match a format the
  provider documents, so a hit is close to a true positive. Only the
  entropy-scored rule trades precision for coverage.
- **Context-aware regexes.** `require_any` / `require_none` let a rule fire
  only when the surrounding file looks a certain way — e.g. a `service_role`
  mention only counts if the same file is client-reachable. See
  [CONTRIBUTING.md](CONTRIBUTING.md).

## Pre-commit hook

vibecheck exits non-zero when it finds something, so it works as a hook without
any wrapper script:

```sh
# .git/hooks/pre-commit  (chmod +x)
#!/bin/sh
vibecheck scan . --short
```

With the [pre-commit](https://pre-commit.com) framework:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Selahattinozdmr/vibecheck
    rev: v1.0.2
    hooks:
      - id: vibecheck
```

Two things to know: it scans the whole project rather than just the staged
files (fine up to a few thousand files, a `--staged` mode is on the roadmap), and
hooks can be skipped with `--no-verify`. Treat the hook as fast feedback and the
CI action as the actual gate.

## GitHub Action

```yaml
# .github/workflows/vibecheck.yml
name: vibecheck
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Selahattinozdmr/vibecheck/action@v1
```

Findings land in **Security → Code scanning**, grouped by rule with the `why`
and `fix` text attached. `fail-on: high` turns it into a merge gate once the
baseline is clean. See [action/README.md](action/README.md) for every input.

## Output formats

- **terminal** (default) — coloured, grouped by file, with why/fix; `--short`
  for one line per finding
- **json** — for scripting and custom tooling
- **sarif** — for [GitHub Code Scanning](https://docs.github.com/en/code-security/code-scanning)

## How it works

Rules live in YAML (`rules/*.yaml`) and are compiled into the binary at build
time. The engine supports four rule kinds:

| Kind | What it does |
|---|---|
| `regex` | Match a Go (RE2) pattern against file content, with optional `require_any`/`require_none` context checks |
| `entropy` | Match first, then score Shannon entropy of the captured value — for secrets with no fixed format |
| `path` | Flag a file purely by name (`**/.env`, `**/*service-account*.json`) |
| `structural` | Hand-written Go analyzers for checks that need more than one file (see `internal/rules/analyzer.go`) |

Everything runs locally. The scanner reads files, applies rules, prints
findings. It does not resolve packages, query vulnerability databases, or
contact your application — which means it is safe to run on a laptop with no
network, in a pre-commit hook, and on code you do not trust to execute.

## Limitations

vibecheck is a linter, not a penetration test. It will not find:

- logic flaws (IDOR, privilege escalation) that need to understand your data model
- injection in code that builds SQL/HTML dynamically across files
- anything that only appears at runtime (misconfigured buckets, leaked env vars
  in a hosting dashboard)
- dependency CVEs — planned, not implemented (`internal/rules` has no OSV client yet)

A clean scan means "none of these 41 mistakes are present", not "this app is
secure".

## Roadmap

- [x] Rule engine, CLI, terminal/JSON/SARIF output
- [x] Control group 1: provider secrets, private keys, committed `.env`, DB URLs
- [x] Control group 2: Supabase/Firebase key exposure and open rules files
- [x] Control group 3: write routes with no auth call, unverified JWTs
- [x] Control group 4: CORS misconfiguration
- [x] Control group 5: debug/admin surface
- [x] Control group 7: weak and default secrets
- [x] Control group 8: unrestricted upload
- [x] GitHub Action with SARIF upload
- [ ] Control group 6: dependency CVEs via [OSV.dev](https://osv.dev) (opt-in, needs network)
- [ ] Structural analyzer for a `service_role` key re-exported into a client component from another file
- [ ] `--baseline` to fail only on findings a PR introduces
- [ ] Inline PR comments, not just a SARIF upload

**Not planned:** dynamic scanning, sending requests to your app, exploit
execution, or running untrusted code in a sandbox. If you need that, this is
the wrong tool on purpose.

## Contributing

New rules are the easiest way to contribute: most are a single YAML entry, no
Go required. See [CONTRIBUTING.md](CONTRIBUTING.md) for the schema and
[RULES.md](RULES.md) for what already exists. Run `go test ./...` before
sending a PR — the suite compiles every shipped rule and scans a fixture
project.

## License

[MIT](LICENSE)

Built by [Ozdex](https://ozdex.dev/?utm_source=github&utm_medium=readme).
