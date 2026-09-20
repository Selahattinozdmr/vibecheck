package rules

import "math"

// ShannonEntropy returns the Shannon entropy of s in bits per character.
// Random-looking secrets (API keys, tokens) sit high (~4.0-4.5 for
// base62-ish alphabets); English words and common placeholders sit low.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}

	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}

	entropy := 0.0
	length := float64(len(s))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}
