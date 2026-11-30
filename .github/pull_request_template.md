## What changed

<!-- One paragraph. Link the issue if there is one. -->

## Type

- [ ] New rule (YAML) — rule ID:
- [ ] Rule fix (false positive / false negative)
- [ ] CLI / output change
- [ ] Docs

## Checklist

- [ ] `go build ./... && go vet ./... && go test ./...` pass, `gofmt -l .` is empty
- [ ] New or changed rule has a positive **and** a negative case in `internal/scanner/scanner_test.go`
- [ ] `why` and `fix` are written for someone without a security background
- [ ] Severity reflects real impact, not how easy the pattern was to write
- [ ] No new network calls, no scanning of the app at runtime
- [ ] `RULES.md` regenerated if the rule list changed (`vibecheck rules list > …`)

## Sample output

```console
$ vibecheck scan . --only <group>
...
```
