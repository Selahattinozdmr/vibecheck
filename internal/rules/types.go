// Package rules defines vibecheck's rule schema: the YAML shape rule files are
// parsed into, plus the Go types used once rules are loaded and compiled.
package rules

import "regexp"

// Severity ranks how urgently a finding should be fixed. Order matters: it is
// used to satisfy `--severity <level>` filtering (keep findings >= level).
type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
)

// severityRank gives each severity a comparable weight, highest first.
var severityRank = map[Severity]int{
	Critical: 4,
	High:     3,
	Medium:   2,
	Low:      1,
}

// AtLeast reports whether s is at least as severe as min (e.g. Critical.AtLeast(High) == true).
func (s Severity) AtLeast(min Severity) bool {
	return severityRank[s] >= severityRank[min]
}

// Valid reports whether s is one of the four known severities.
func (s Severity) Valid() bool {
	_, ok := severityRank[s]
	return ok
}

// Category groups rules into the control groups described in the product spec.
// It is also the value matched by `--only <category>[,<category>...]` and `--skip`.
type Category string

const (
	CategorySecrets    Category = "secrets"
	CategorySupabase   Category = "supabase-firebase"
	CategoryAuth       Category = "auth"
	CategoryCORS       Category = "cors"
	CategoryDebug      Category = "debug"
	CategoryDeps       Category = "deps"
	CategoryWeakSecret Category = "weak-secret"
	CategoryUpload     Category = "upload"
)

// Kind selects which engine evaluates a rule.
type Kind string

const (
	// KindRegex matches a compiled regular expression against file content.
	// This covers the large majority of rules: secret patterns, debug routes,
	// weak-default strings, etc.
	KindRegex Kind = "regex"

	// KindEntropy flags high-entropy tokens captured by Regex's first capture
	// group (or the whole match if there is no group), in addition to the
	// regex matching at all. Used for generic "looks like a random secret"
	// detection where a fixed pattern isn't possible.
	KindEntropy Kind = "entropy"

	// KindPath flags a file purely by its path matching Paths.Include/Exclude,
	// with no content regex — one Finding per matching file. Used for
	// "this file shouldn't be committed at all" checks (a tracked .env,
	// GCP/Firebase service-account JSON files, .pem files) where the mere
	// presence of the file is the problem.
	KindPath Kind = "path"

	// KindStructural delegates to a hand-written Go analyzer registered under
	// the rule's ID (see internal/rules/analyzer.go). Used when a finding
	// depends on more than a single-file regex match — e.g. "no auth check
	// before a DB write in this route handler", or a two-file relationship
	// like a client component importing a service-role key. The YAML entry
	// still supplies id/description/severity/why/fix/references so output
	// formatting stays uniform across both kinds.
	KindStructural Kind = "structural"
)

// PathFilter narrows which files a rule applies to, using gitignore-style glob
// patterns (matched with doublestar semantics: ** matches across directories).
type PathFilter struct {
	// Include restricts the rule to matching files. Empty means "all files".
	Include []string `yaml:"include,omitempty"`
	// Exclude drops files even if they matched Include.
	Exclude []string `yaml:"exclude,omitempty"`
}

// EntropyConfig tunes KindEntropy rules.
type EntropyConfig struct {
	Enabled   bool    `yaml:"enabled"`
	MinBits   float64 `yaml:"min_bits,omitempty"`   // Shannon entropy threshold, e.g. 3.5
	MinLength int     `yaml:"min_length,omitempty"` // minimum token length before entropy is even checked
}

// RawRule is the exact shape of one rule as written in YAML. Fields are
// strings/primitives only; RawRule.Compile() turns it into a Rule.
type RawRule struct {
	ID          string         `yaml:"id"`
	Description string         `yaml:"description"`
	Category    Category       `yaml:"category"`
	Severity    Severity       `yaml:"severity"`
	Type        Kind           `yaml:"type"`
	Regex       string         `yaml:"regex,omitempty"`
	Paths       PathFilter     `yaml:"paths,omitempty"`
	Entropy     *EntropyConfig `yaml:"entropy,omitempty"`
	// RequireAny/RequireNone let a regex rule additionally require that other
	// patterns do/don't appear in the same file, without writing a structural
	// analyzer. Example: flag a service-role key regex only when the file
	// RequireAny-matches `"use client"` or a NEXT_PUBLIC_ prefixed usage.
	RequireAny  []string `yaml:"require_any,omitempty"`
	RequireNone []string `yaml:"require_none,omitempty"`

	Why        string   `yaml:"why"`
	Fix        string   `yaml:"fix"`
	References []string `yaml:"references,omitempty"`
}

// RuleFile is the top-level document in each rules/*.yaml file.
type RuleFile struct {
	Version int       `yaml:"version"`
	Rules   []RawRule `yaml:"rules"`
}

// Rule is a RawRule with its regexes pre-compiled, ready to run.
type Rule struct {
	ID          string
	Description string
	Category    Category
	Severity    Severity
	Type        Kind

	Regex       *regexp.Regexp
	Paths       PathFilter
	Entropy     *EntropyConfig
	RequireAny  []*regexp.Regexp
	RequireNone []*regexp.Regexp

	Why        string
	Fix        string
	References []string

	// SourceFile is the rules/*.yaml file this rule was loaded from, kept for
	// error messages and `vibecheck rules list` style debugging.
	SourceFile string
}
