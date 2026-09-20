package rules

// Analyzer is a hand-written detector for findings that need more than a
// single regex match against one file — e.g. "this route writes to the
// database but no auth check appears in the same handler" (control group 3),
// or reconciling a CORS config across a whole project (group 4). Each
// analyzer is registered under the rule ID whose YAML metadata (severity,
// why, fix, references) it reports under, keeping every finding's shape
// uniform regardless of which engine produced it.
//
// Analyzers are implemented per control group in later phases; this file
// only fixes the extension point so the schema and CLI can be reviewed now.
type Analyzer interface {
	// Analyze inspects the whole project rooted at root and returns findings
	// for rule.ID. files lists every file the scanner walked, already
	// filtered by rule.Paths, as paths relative to root.
	Analyze(rule *Rule, root string, files []string) ([]Finding, error)
}

// analyzers maps a structural rule's ID to its implementation. Populated by
// each control group's init() as it's implemented (see e.g. a future
// internal/rules/auth.go for control group 3).
var analyzers = map[string]Analyzer{}

// RegisterAnalyzer wires an Analyzer up to the structural rule with the given
// ID. Call it from an init() in the file that implements the analyzer.
func RegisterAnalyzer(ruleID string, a Analyzer) {
	analyzers[ruleID] = a
}

// AnalyzerFor returns the Analyzer registered for ruleID, if any.
func AnalyzerFor(ruleID string) (Analyzer, bool) {
	a, ok := analyzers[ruleID]
	return a, ok
}
