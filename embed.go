// Package vibecheck exists only to embed the project's default rule files.
// go:embed patterns can't reach outside the directory of the file that
// declares them, so this lives at the repo root (next to /rules) instead of
// under internal/rules — that way rules/*.yaml stays the single source of
// truth that contributors edit, per CONTRIBUTING.md.
package vibecheck

import "embed"

// DefaultRules holds every *.yaml file under /rules, compiled into the binary
// at build time so vibecheck ships as a single dependency-free executable.
//
//go:embed all:rules
var DefaultRules embed.FS
