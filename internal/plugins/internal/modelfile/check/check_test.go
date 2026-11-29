package check_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
)

func TestExcerpt(t *testing.T) {
	long := strings.Repeat("a", 300)
	cases := []struct {
		name string
		text string
		i    int
		want string
	}{
		{"middle line", "one\n  two three  \nfour", 7, "two three"},
		{"first line", "one\ntwo", 0, "one"},
		{"last line", "one\ntwo", 5, "two"},
		{"index past the end", "one", 9, "one"},
		{"long line", long, 10, strings.Repeat("a", 130) + "..."},
		{"window around the index", strings.Repeat("a", 100) + "MATCH" + strings.Repeat("b", 200), 100, "..." + strings.Repeat("a", 40) + "MATCH" + strings.Repeat("b", 115) + "..."},
		{"a cut keeps whole runes", strings.Repeat("\u00e9", 200), 201, "..." + strings.Repeat("\u00e9", 81) + "..."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, check.Excerpt(tc.text, tc.i))
		})
	}
}

func TestFingerprintFollowsTheVersions(t *testing.T) {
	a := check.Check{Info: check.Info{ID: "a"}, Version: 1}
	b := check.Check{Info: check.Info{ID: "b"}, Version: 1}
	bumped := b
	bumped.Version = 2
	assert.Equal(t, check.Fingerprint([]check.Check{a, b}), check.Fingerprint([]check.Check{a, b}))
	assert.NotEqual(t, check.Fingerprint([]check.Check{a, b}), check.Fingerprint([]check.Check{a, bumped}))
	assert.NotEqual(t, check.Fingerprint([]check.Check{a}), check.Fingerprint([]check.Check{a, b}))
}
