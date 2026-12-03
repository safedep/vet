package tmpl

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	commentRe = regexp.MustCompile(`(?s)\{#.*?#\}`)
	trimRe    = regexp.MustCompile(`(\{[%{])[-+]|[-+]([%}]\})`)
	spaceRe   = regexp.MustCompile(`\s+`)
)

// Normalize removes the comments, the trim marks and the runs of white
// space of a template source, so two copies of one template that differ
// only in format give one text.
func Normalize(src string) string {
	src = commentRe.ReplaceAllString(src, "")
	src = trimRe.ReplaceAllString(src, "$1$2")
	src = strings.ReplaceAll(src, `\n`, " ")
	return strings.TrimSpace(spaceRe.ReplaceAllString(src, " "))
}

// Fingerprint is the sha256 of the normalized source, cut to 16 hex
// digits. A list of known templates holds fingerprints.
func Fingerprint(src string) string {
	h := sha256.Sum256([]byte(Normalize(src)))
	return hex.EncodeToString(h[:8])
}
