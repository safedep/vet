package use

import (
	"slices"
	"strings"
	"unicode"
)

// checksumWords are the words of the name of a function that builds a
// checksum or a cache key. Two words that join to one, as cache and key,
// count as that word.
var checksumWords = []string{"etag", "checksum", "cachekey", "contenthash"}

// securityWords keep a function a security use, whatever its other words
// say. A fingerprint is not a checksum word: a key fingerprint identifies a
// key.
var securityWords = []string{"sign", "signature", "verify", "password", "secret", "token", "auth", "fingerprint"}

var checksum = Check{
	Name: "checksum",
	Run: func(s Site) (string, bool) {
		return "the function builds a checksum or a cache key", s.Operation == "hash" && checksumName(words(s.Function))
	},
}

// checksumName reports a name with a checksum word and no security word.
func checksumName(ws []string) bool {
	found := false
	for i, w := range ws {
		if slices.Contains(securityWords, w) {
			return false
		}
		if slices.Contains(checksumWords, w) || (i+1 < len(ws) && slices.Contains(checksumWords, w+ws[i+1])) {
			found = true
		}
	}
	return found
}

// words splits a function name into lower-case words at a dot, an
// underscore, a hyphen and a change of case, as computeETag into compute, e
// and tag.
func words(name string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(name)
	for i, r := range rs {
		switch {
		case r == '.' || r == '_' || r == '-':
			flush()
			continue
		case unicode.IsUpper(r) && i > 0 && (unicode.IsLower(rs[i-1]) || unicode.IsDigit(rs[i-1]) || (i+1 < len(rs) && unicode.IsLower(rs[i+1]) && unicode.IsUpper(rs[i-1]))):
			flush()
		}
		cur = append(cur, r)
	}
	flush()
	return out
}
