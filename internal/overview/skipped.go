package overview

import (
	"fmt"
	"strings"
)

// skippedChecks names the checks that need the data of each enricher that
// a config can turn off.
var skippedChecks = map[string][]string{
	"insights":   {"vulnerability", "license"},
	"malysis":    {"malware"},
	"actionrefs": {"action commit"},
}

// SkippedChecks names the checks that need the data of the enrichers that
// a scan skipped, as "vulnerability, license and malware".
func SkippedChecks(enrichers []string) string {
	var checks []string
	for _, e := range enrichers {
		checks = append(checks, skippedChecks[e]...)
	}
	return JoinAnd(checks)
}

// SkippedKeys names the config keys that turned the enrichers off, as
// "plugins.insights.enabled and plugins.malysis.enabled are false".
func SkippedKeys(enrichers []string) string {
	keys := make([]string, 0, len(enrichers))
	for _, e := range enrichers {
		keys = append(keys, fmt.Sprintf("plugins.%s.enabled", e))
	}
	verb := "is"
	if len(keys) > 1 {
		verb = "are"
	}
	return JoinAnd(keys) + " " + verb + " false"
}

// JoinAnd joins words as "a, b and c".
func JoinAnd(words []string) string {
	if len(words) < 2 {
		return strings.Join(words, "")
	}
	return strings.Join(words[:len(words)-1], ", ") + " and " + words[len(words)-1]
}
