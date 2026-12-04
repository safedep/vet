package use

import (
	"slices"
	"strings"
)

// checksumWords are the parts of the name of a function that builds a
// checksum or a cache key, in lower case.
var checksumWords = []string{"etag", "checksum", "cache_key", "cachekey", "fingerprint", "content_hash"}

var checksum = Check{
	Name: "checksum",
	Run: func(s Site) (string, bool) {
		fn := strings.ToLower(s.Function)
		ok := s.Operation == "hash" && slices.ContainsFunc(checksumWords, func(w string) bool { return strings.Contains(fn, w) })
		return "the function builds a checksum or a cache key", ok
	},
}
