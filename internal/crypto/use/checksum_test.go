package use

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestChecksum(t *testing.T) {
	cases := []struct {
		function, operation string
		want                bool
	}{
		{"computeETag", "hash", true},
		{"Store.cacheKey", "hash", true},
		{"cache_key_for", "hash", true},
		{"file_checksum", "hash", true},
		{"Fingerprint", "hash", true},
		{"content_hash", "hash", true},
		{"sign", "hash", false},
		{"checksum", "sign", false},
		{"checksum", "", false},
	}
	for _, tc := range cases {
		reason, ok := checksum.Run(Site{Function: tc.function, Operation: tc.operation})
		assert.Equal(t, tc.want, ok, tc.function)
		if ok {
			assert.Equal(t, "the function builds a checksum or a cache key", reason)
		}
	}
}
