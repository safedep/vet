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
		{"etag", "hash", true},
		{"get-etag", "hash", true},
		{"Store.cacheKey", "hash", true},
		{"CacheKey", "hash", true},
		{"cachekey", "hash", true},
		{"cache_key_for", "hash", true},
		{"file_checksum", "hash", true},
		{"content_hash", "hash", true},
		{"contentHash", "hash", true},
		// A key fingerprint identifies a key, as paramiko PKey.get_fingerprint
		// that a user reads to accept a host key.
		{"PKey.get_fingerprint", "hash", false},
		{"certificate_fingerprint", "hash", false},
		{"fingerprint_checksum", "hash", false},
		{"keyFingerprintCacheKey", "hash", false},
		// A part of a word is not a word.
		{"resetAgentToken", "hash", false},
		{"getAgentSignature", "hash", false},
		{"setAgent", "hash", false},
		// A name with a security word is a security use.
		{"verify_checksum_signature", "hash", false},
		{"checksumPassword", "hash", false},
		{"sign", "hash", false},
		// Each form of a security word keeps a security use.
		{"tokens_cache_key", "hash", false},
		{"passwd_checksum", "hash", false},
		{"passwords_etag", "hash", false},
		{"signing_checksum", "hash", false},
		{"signed_url_etag", "hash", false},
		{"authn_cache_key", "hash", false},
		{"authenticate_etag", "hash", false},
		{"oauth_etag", "hash", false},
		{"checksum_verified", "hash", false},
		{"VerifiedChecksum", "hash", false},
		{"hmac_checksum", "hash", false},
		{"api_key_checksum", "hash", false},
		{"apiKeyChecksum", "hash", false},
		{"credentials_content_hash", "hash", false},
		{"session_checksum", "hash", false},
		{"csrf_checksum", "hash", false},
		{"jwtContentHash", "hash", false},
		{"secrets_etag", "hash", false},
		{"token_cache_key", "hash", false},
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

func TestWords(t *testing.T) {
	cases := map[string][]string{
		"computeETag":          {"compute", "e", "tag"},
		"HTTPServer.cacheKey":  {"http", "server", "cache", "key"},
		"get_fingerprint":      {"get", "fingerprint"},
		"get-etag":             {"get", "etag"},
		"resetAgentToken":      {"reset", "agent", "token"},
		"":                     nil,
		"Signer.sign_sha1Hash": {"signer", "sign", "sha1", "hash"},
	}
	for in, want := range cases {
		assert.Equal(t, want, words(in), in)
	}
}
