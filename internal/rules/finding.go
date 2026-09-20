package rules

// Finding is one rule match reported to the user.
type Finding struct {
	RuleID      string
	Description string
	Category    Category
	Severity    Severity

	File   string // path relative to the scan root
	Line   int    // 1-indexed
	Column int    // 1-indexed, byte offset within the line

	// Match is the matched text, kept short and never including more context
	// than the match itself — findings must stay safe to paste into a PR
	// comment or CI log without re-leaking the secret they flag.
	Match string

	Why        string
	Fix        string
	References []string
}
