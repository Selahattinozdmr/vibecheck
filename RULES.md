# Rule reference

Every rule vibecheck ships, generated from the embedded rule set:

```bash
vibecheck rules list          # this table
vibecheck rules list --json   # same data as JSON
```

Each rule carries three things beyond its pattern: a one-line description, a
plain-language **why** (what an attacker gains), and a concrete **fix** (what
to change, in which file, with which setting). The `why` and `fix` text lives
in `rules/*.yaml` next to the rule itself — there is no separate prose to keep
in sync.

## Severities

| Severity | Meaning |
|---|---|
| `critical` | A live credential or direct data breach path. Rotate/remove before anything else. |
| `high` | Exploitable with no special access, or a credential that grants broad power. |
| `medium` | Real risk that needs a second look, or a defence-in-depth gap. |
| `low` | Hygiene. Worth fixing, safe to schedule. |

## Control groups

| Group | What it covers | Rules |
|---|---|---|
| `secrets` | Provider-format credentials, private keys, committed `.env` files, connection strings, generic high-entropy values | 20 |
| `supabase-firebase` | `service_role`/`sb_secret_` keys in client code, `NEXT_PUBLIC_` server secrets, open Firestore/Storage rules | 5 |
| `auth` | Write endpoints defined in a file with no auth call, JWTs decoded without verification | 3 |
| `cors` | Wildcard/reflected origins, wildcard `Access-Control-Allow-Origin` | 3 |
| `debug` | Django/Flask debug mode, shipped source maps, GraphQL introspection, committed debug routes | 5 |
| `weak-secret` | Placeholder values, short JWT secrets, default admin credentials | 3 |
| `upload` | `multer` with no size limit, upload handlers with no type check | 2 |

`--only` and `--skip` take these group names, comma-separated.

## The table

| Rule | Control group | Severity | Checks |
|---|---|---|---|
| `express-write-route-no-auth-check` | auth | high | Express write route with no auth middleware on the file |
| `jwt-decoded-without-verification` | auth | high | JWT decoded without signature verification |
| `nextjs-route-no-auth-check` | auth | high | Next.js route handler writes data with no auth check in the file |
| `access-control-allow-origin-wildcard` | cors | medium | Access-Control-Allow-Origin set to * |
| `cors-reflects-request-origin` | cors | high | CORS reflects the request Origin header |
| `cors-wildcard-with-credentials` | cors | high | CORS allows any origin together with credentials |
| `debug-route-committed` | debug | medium | Debug or test route committed to the API |
| `django-debug-true` | debug | high | Django DEBUG = True in settings |
| `flask-debug-true` | debug | high | Flask app running with debug=True |
| `graphql-introspection-enabled` | debug | medium | GraphQL introspection enabled unconditionally |
| `nextjs-production-source-maps` | debug | medium | Next.js ships browser source maps in production |
| `anthropic-api-key` | secrets | critical | Anthropic (Claude) API key found in source |
| `aws-access-key-id` | secrets | critical | AWS access key ID found in source |
| `aws-secret-access-key` | secrets | critical | AWS secret access key found in source |
| `cloudinary-credentials` | secrets | high | Cloudinary URL with embedded API secret |
| `committed-env-file` | secrets | high | A .env file is tracked in the repo |
| `db-connection-string-plaintext-password` | secrets | high | Database connection string with a plaintext password |
| `gcp-service-account-json` | secrets | critical | Google Cloud service-account key file committed to the repo |
| `generic-high-entropy-secret` | secrets | medium | High-entropy string assigned to a secret-like variable name |
| `github-fine-grained-token` | secrets | critical | GitHub fine-grained personal access token found in source |
| `github-token` | secrets | critical | GitHub token found in source |
| `google-api-key` | secrets | high | Google API key found in source |
| `npm-token` | secrets | critical | npm access token found in source |
| `openai-api-key` | secrets | critical | OpenAI API key found in source |
| `private-key-block` | secrets | critical | Private key (PEM/RSA/SSH) committed to the repo |
| `sendgrid-api-key` | secrets | high | SendGrid API key found in source |
| `slack-token` | secrets | high | Slack token found in source |
| `stripe-live-restricted-key` | secrets | high | Stripe live restricted key found in source |
| `stripe-live-secret-key` | secrets | critical | Stripe live secret key found in source |
| `telegram-bot-token` | secrets | high | Telegram bot token found in source |
| `twilio-api-key` | secrets | high | Twilio API key found in source |
| `firestore-rules-open` | supabase-firebase | critical | Firestore rules allow public read/write |
| `next-public-server-secret` | supabase-firebase | high | Server-only secret exposed through a NEXT_PUBLIC_ variable |
| `storage-rules-open` | supabase-firebase | critical | Firebase Storage rules allow public read/write |
| `supabase-secret-key-hardcoded` | supabase-firebase | critical | Supabase secret key (sb_secret_…) hardcoded in source |
| `supabase-service-role-key-in-client-code` | supabase-firebase | critical | Supabase service_role key referenced in client-reachable code |
| `multer-without-limits` | upload | medium | multer configured with no file size limit |
| `upload-handler-without-type-check` | upload | medium | Upload handler with no MIME/type validation nearby |
| `default-admin-credentials` | weak-secret | high | Default admin credentials hardcoded |
| `placeholder-secret-value` | weak-secret | high | Secret set to a placeholder value |
| `short-jwt-secret` | weak-secret | high | JWT/session secret is too short to be safe |

41 rules across 7 control groups.

## Adding a rule

Most rules are a single YAML entry and need no Go at all. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the schema, the `require_any` /
`require_none` context trick, and the review checklist a new rule has to pass.

Rules are expected to be *narrow*: a fixed provider format, or a structural
pattern that is unambiguous. If a check needs to reason about more than one
file, it belongs in a Go analyzer (see `internal/rules/analyzer.go`), not in a
regex.
