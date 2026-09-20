# vibecheck

**A static, offline security scanner for apps built with AI coding tools.**

Cursor, Lovable, v0, Replit Agent, and bolt.new can ship a working app in an
afternoon — but "working" and "not leaking your database to the entire
internet" are different bars. vibecheck checks for the mistakes that keep
showing up in AI-generated Next.js/Supabase/Stripe apps: service-role keys
shipped to the browser, API routes with no auth check, wildcard CORS,
committed `.env` files, and known-vulnerable dependencies.

It runs as a single binary, entirely offline (one exception: a read-only
query to the public [OSV.dev](https://osv.dev) vulnerability database, if you
don't pass `--skip deps`). No network requests to your app, no exploits, no
containers spun up — it reads your source code and tells you what's wrong in
plain language.

> **Status:** early scaffold. The rule engine, CLI, and output formats work;
> the full rule set is being built out control-group by control-group (see
> [Roadmap](#roadmap)). Contributions welcome — see
> [CONTRIBUTING.md](CONTRIBUTING.md).

## Before / after

```tsx
// app/dashboard/page.tsx
"use client";

const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY  // 🚨 shipped to every browser
);
```

```
app/dashboard/page.tsx
  [CRITICAL] supabase-service-role-key-in-client-code:5  Supabase service_role key referenced in client-reachable code
    Why: The Supabase service_role key bypasses every Row Level Security
    policy in your database. If it ships to the browser, anyone can open
    devtools and read or write any row in any table.
    Fix: Move this into a Server Action or Route Handler with no "use client"
    at the top, and read the key from a non-NEXT_PUBLIC_ env var.
```

```tsx
// app/dashboard/actions.ts  (no "use client" — runs on the server only)
"use server";

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY  // ✅ never bundled to the client
);
```

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/Selahattinozdmr/vibecheck/main/install.sh | sh
```

```bash
brew install vibecheck/tap/vibecheck   # coming soon
```

```bash
go install github.com/Selahattinozdmr/vibecheck/cmd/vibecheck@latest
```

## Quickstart

```bash
vibecheck scan .
```

```bash
vibecheck scan . --format sarif > results.sarif   # for GitHub Code Scanning
vibecheck scan . --format json                    # for scripting
vibecheck scan . --severity high                  # only high/critical
vibecheck scan . --skip deps                      # fully offline, no OSV.dev query
vibecheck scan . --only secrets,auth              # just these control groups
```

Exit code is non-zero if any finding is reported — plug it straight into CI.

## What it checks

| # | Control group | Severity range |
|---|---|---|
| 1 | Secret scanning (OpenAI, Anthropic, Stripe, AWS, GCP, Azure, Supabase, Firebase, Twilio, SendGrid, Mailgun, Cloudinary, GitHub, npm, Docker, Slack, JWT/private keys, generic high-entropy strings, committed `.env` files, DB connection strings) | critical–medium |
| 2 | Supabase/Firebase service-role key shipped to client code | critical |
| 3 | API routes / Server Actions that write to the DB with no auth check | high |
| 4 | CORS misconfiguration (`Access-Control-Allow-Origin: *` + credentials) | high |
| 5 | Debug/admin surface left exposed (Django `DEBUG=True`, unguarded `/api/debug`, open GraphQL introspection, source maps in prod) | high–medium |
| 6 | Known-vulnerable dependencies (via [OSV.dev](https://osv.dev), high/critical only) | high–critical |
| 7 | Weak or default secrets (`"changeme"`, short JWT/session secrets) | high–medium |
| 8 | Unrestricted file upload (no MIME/size checks) | medium |

Every finding explains **why it matters** and **how to fix it** in plain
language — no security jargon assumed.

## Output formats

- **terminal** (default) — colored, grouped by file
- **json** — for scripting and custom tooling
- **sarif** — for [GitHub Code Scanning](https://docs.github.com/en/code-security/code-scanning)

## GitHub Action

```yaml
# .github/workflows/vibecheck.yml
name: vibecheck
on: [pull_request]
permissions:
  contents: read
  security-events: write
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Selahattinozdmr/vibecheck/action@v1
```

Three lines, and every PR gets a SARIF upload to the Security tab plus a
summarized comment. See [action/README.md](action/README.md) for options.

## How it works

- Rules live in YAML (`/rules/*.yaml`) — see
  [CONTRIBUTING.md](CONTRIBUTING.md) for the schema.
- The engine supports plain regex, regex + Shannon-entropy scoring, "this
  file shouldn't exist" path checks, and hand-written Go analyzers for
  findings that need more context than a single regex (missing auth checks,
  CORS config reconciliation).
- Nothing here makes a network call to your application, runs an exploit, or
  spins up a sandbox. The one exception is a read-only query to OSV.dev for
  dependency CVEs (`--skip deps` to disable even that).

## Roadmap

- [x] Rule engine, CLI, terminal/JSON/SARIF output
- [ ] Control group 1: full secret provider list
- [ ] Control group 2: Supabase/Firebase service-role detection (structural analyzer for cross-file re-exports)
- [ ] Control group 3: missing auth check heuristics (Next.js, Express, Django, Flask)
- [ ] Control group 4: CORS misconfiguration
- [ ] Control group 5: debug/admin exposure
- [ ] Control group 6: OSV.dev dependency scanning
- [ ] Control group 7: weak/default secrets
- [ ] Control group 8: unrestricted file upload
- [ ] GitHub Action + PR comment bot
- [ ] Opt-in anonymous telemetry (scan ran + finding count + which control groups triggered — never file contents or secret values)

**Not planned:** dynamic scanning, live network requests to your app, exploit
execution, or sandbox/container orchestration. If you need that, this isn't
the tool (yet) — see [CONTRIBUTING.md](CONTRIBUTING.md) for scope rationale.

## Contributing

New rules are the easiest way to contribute — most are a YAML entry, no Go
required. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
