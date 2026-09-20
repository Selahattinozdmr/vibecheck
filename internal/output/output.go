// Package output renders scan results as colored terminal text, JSON, or
// SARIF (for GitHub Code Scanning).
package output

import (
	"fmt"
	"io"

	"github.com/Selahattinozdmr/vibecheck/internal/scanner"
)

type Format string

const (
	Terminal Format = "terminal"
	JSON     Format = "json"
	SARIF    Format = "sarif"
)

// Write renders result to w in the given format.
func Write(w io.Writer, format Format, result *scanner.Result) error {
	switch format {
	case Terminal, "":
		return writeTerminal(w, result)
	case JSON:
		return writeJSON(w, result)
	case SARIF:
		return writeSARIF(w, result)
	default:
		return fmt.Errorf("unknown output format %q (want terminal, json, or sarif)", format)
	}
}
