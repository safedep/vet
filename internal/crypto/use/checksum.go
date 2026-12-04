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

// securityStems keep a function a security use, whatever its other words
// say. A stem matches the start of a word, or of two words that join, so
// token matches tokens and api key matches apikey. A fingerprint is not a
// checksum: a key fingerprint identifies a key.
var securityStems = []string{
	"sign", "verif", "passw", "secret", "token", "auth", "oauth", "credential", "hmac",
	"session", "csrf", "jwt", "apikey", "fingerprint",
}

var checksum = Check{
	Name: "checksum",
	Run: func(s Site) (string, bool) {
		return "the function builds a checksum or a cache key", s.Operation == "hash" && checksumName(words(s.Function))
	},
}

// checksumName reports a name with a checksum word and no security word.
func checksumName(ws []string) bool {
	security := func(w string) bool {
		return slices.ContainsFunc(securityStems, func(stem string) bool { return strings.HasPrefix(w, stem) })
	}
	found := false
	for i, w := range ws {
		pair := w
		if i+1 < len(ws) {
			pair += ws[i+1]
		}
		if security(w) || security(pair) {
			return false
		}
		if slices.Contains(checksumWords, w) || slices.Contains(checksumWords, pair) {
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
