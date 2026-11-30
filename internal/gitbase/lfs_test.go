package gitbase

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseLFSPointer(t *testing.T) {
	oid := strings.Repeat("ab", 32)
	cases := []struct {
		name, data string
		want       LFSPointer
		ok         bool
	}{
		{"pointer", LFSVersion + "\noid sha256:" + oid + "\nsize 12\n", LFSPointer{OID: oid, Size: 12}, true},
		{"no final line feed", LFSVersion + "\noid sha256:" + oid + "\nsize 12", LFSPointer{}, false},
		{"CRLF", LFSVersion + "\r\noid sha256:" + oid + "\r\nsize 12\r\n", LFSPointer{}, false},
		{"extension", LFSVersion + "\next-0-foo sha256:" + oid + "\noid sha256:" + oid + "\nsize 12\n", LFSPointer{}, false},
		{"short oid", LFSVersion + "\noid sha256:abab\nsize 12\n", LFSPointer{}, false},
		{"upper-case oid", LFSVersion + "\noid sha256:" + strings.ToUpper(oid) + "\nsize 12\n", LFSPointer{}, false},
		{"other hash", LFSVersion + "\noid sha1:" + oid + "\nsize 12\n", LFSPointer{}, false},
		{"negative size", LFSVersion + "\noid sha256:" + oid + "\nsize -1\n", LFSPointer{}, false},
		{"size with a sign", LFSVersion + "\noid sha256:" + oid + "\nsize +12\n", LFSPointer{}, false},
		{"other version", "version https://example.invalid/spec\noid sha256:" + oid + "\nsize 12\n", LFSPointer{}, false},
		{"a text file", "hello\n", LFSPointer{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseLFSPointer([]byte(tc.data))
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestLFSPointerMatches(t *testing.T) {
	object := []byte("the bytes of a model")
	p := LFSPointer{OID: fmt.Sprintf("%x", sha256.Sum256(object)), Size: int64(len(object))}
	fsys := fstest.MapFS{
		"m.pkl":     {Data: object},
		"other.pkl": {Data: []byte("the bytes of a MODEL")},
		"short.pkl": {Data: object[1:]},
	}
	for name, want := range map[string]bool{"m.pkl": true, "other.pkl": false, "short.pkl": false} {
		got, err := p.Matches(fsys, name)
		require.NoError(t, err)
		assert.Equal(t, want, got, name)
	}
	_, err := p.Matches(fsys, "missing.pkl")
	assert.Error(t, err)
}
