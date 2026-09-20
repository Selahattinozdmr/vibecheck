package rules

import (
	"regexp"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// Evaluate runs a compiled regex/entropy/path rule against one file's content
// and returns every match as a Finding. relPath must use forward slashes and
// be relative to the scan root — that's what Paths.Include/Exclude match
// against. Structural rules (Kind == KindStructural) are not run here; see
// internal/rules/analyzer.go.
func Evaluate(rule *Rule, relPath string, content []byte) []Finding {
	if rule.Type != KindRegex && rule.Type != KindEntropy && rule.Type != KindPath {
		return nil
	}
	if !pathMatches(rule.Paths, relPath) {
		return nil
	}

	if rule.Type == KindPath {
		return []Finding{{
			RuleID:      rule.ID,
			Description: rule.Description,
			Category:    rule.Category,
			Severity:    rule.Severity,
			File:        relPath,
			Line:        1,
			Column:      1,
			Why:         rule.Why,
			Fix:         rule.Fix,
			References:  rule.References,
		}}
	}

	text := string(content)
	if len(rule.RequireAny) > 0 && !anyMatch(rule.RequireAny, text) {
		return nil
	}
	if anyMatch(rule.RequireNone, text) {
		return nil
	}

	var findings []Finding
	for _, m := range rule.Regex.FindAllStringSubmatchIndex(text, -1) {
		fullStart, fullEnd := m[0], m[1]

		// A capture group, if present, marks the secret itself (as opposed to
		// surrounding literal text like `sk-` or `="`); entropy and redaction
		// key off that instead of the whole match when it's available.
		valueStart, valueEnd := fullStart, fullEnd
		if len(m) >= 4 && m[2] >= 0 {
			valueStart, valueEnd = m[2], m[3]
		}
		value := text[valueStart:valueEnd]

		if rule.Type == KindEntropy && !passesEntropy(rule, value) {
			continue
		}

		line, col := lineCol(text, fullStart)
		findings = append(findings, Finding{
			RuleID:      rule.ID,
			Description: rule.Description,
			Category:    rule.Category,
			Severity:    rule.Severity,
			File:        relPath,
			Line:        line,
			Column:      col,
			Match:       Redact(text[fullStart:fullEnd]),
			Why:         rule.Why,
			Fix:         rule.Fix,
			References:  rule.References,
		})
	}
	return findings
}

func passesEntropy(rule *Rule, value string) bool {
	minLen, minBits := 20, 3.5
	if rule.Entropy != nil {
		if rule.Entropy.MinLength > 0 {
			minLen = rule.Entropy.MinLength
		}
		if rule.Entropy.MinBits > 0 {
			minBits = rule.Entropy.MinBits
		}
	}
	return len(value) >= minLen && ShannonEntropy(value) >= minBits
}

func pathMatches(f PathFilter, relPath string) bool {
	if len(f.Include) > 0 {
		included := false
		for _, pat := range f.Include {
			if ok, _ := doublestar.Match(pat, relPath); ok {
				included = true
				break
			}
		}
		if !included {
			return false
		}
	}
	for _, pat := range f.Exclude {
		if ok, _ := doublestar.Match(pat, relPath); ok {
			return false
		}
	}
	return true
}

func anyMatch(patterns []*regexp.Regexp, text string) bool {
	for _, p := range patterns {
		if p.MatchString(text) {
			return true
		}
	}
	return false
}

func lineCol(text string, offset int) (line, col int) {
	line = 1
	lastNewline := -1
	for i := 0; i < offset; i++ {
		if text[i] == '\n' {
			line++
			lastNewline = i
		}
	}
	return line, offset - lastNewline
}

// Redact shortens a matched secret so findings stay safe to print in a
// terminal, PR comment, or CI log without reproducing the live credential.
func Redact(s string) string {
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + strings.Repeat("*", len(s)-8) + s[len(s)-4:]
}
