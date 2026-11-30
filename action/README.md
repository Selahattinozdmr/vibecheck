# vibecheck GitHub Action

Runs [vibecheck](https://github.com/Selahattinozdmr/vibecheck) on every pull
request, uploads the findings to the repository's Security tab as SARIF, and
optionally fails the job.

```yaml
name: vibecheck
on: [pull_request]
permissions:
  contents: read
  security-events: write   # required to upload SARIF
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Selahattinozdmr/vibecheck/action@v1
```

That is the whole setup. Findings show up under **Security → Code scanning**,
grouped by rule, with the `why` and `fix` text in the rule description.

## Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Directory or file to scan. |
| `version` | `latest` | vibecheck release to install, without the leading `v`. Pin it for reproducible runs. |
| `severity` | `low` | Minimum severity to report: `critical`, `high`, `medium`, `low`. |
| `only` | — | Comma-separated control groups to run exclusively, e.g. `secrets,auth`. |
| `skip` | — | Comma-separated control groups to skip, e.g. `upload,debug`. |
| `upload-sarif` | `true` | Upload the report to GitHub Code Scanning. |
| `fail-on` | `never` | Fail the job at this severity or above: `never`, `any`, `critical`, `high`, `medium`, `low`. |

## Outputs

| Output | Description |
|---|---|
| `sarif-file` | Path to the generated SARIF report. |
| `findings` | Number of findings reported. |

## Failing the build

`fail-on` defaults to `never` so a first rollout does not block every PR. Once
the repo is clean, tighten it:

```yaml
      - uses: Selahattinozdmr/vibecheck/action@v1
        with:
          fail-on: high        # block PRs that add a critical/high finding
```

## Notes

- The action runs on Linux and macOS runners; Windows is not supported yet
  (the scanner itself is portable, the install step is not).
- No network access is made to your application. The only outbound request is
  downloading the release archive.
- SARIF upload needs `security-events: write`. On pull requests from forks the
  upload is skipped by GitHub's own permissions model, which is expected.
