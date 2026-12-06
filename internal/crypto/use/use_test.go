package use

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEachCheckHasOneFile(t *testing.T) {
	seen := map[string]bool{}
	snake := regexp.MustCompile(`([a-z])([A-Z])`)
	for _, c := range All {
		assert.False(t, seen[c.Name], "check %s is in All two times", c.Name)
		seen[c.Name] = true
		require.NotNil(t, c.Run, c.Name)
		file := strings.ToLower(snake.ReplaceAllString(c.Name, "${1}_${2}"))
		_, err := os.Stat(file + ".go")
		assert.NoError(t, err, "check %s has its own file", c.Name)
		_, err = os.Stat(file + "_test.go")
		assert.NoError(t, err, "check %s has its own test file", c.Name)
	}
	assert.Len(t, All, 4)
}

func TestOf(t *testing.T) {
	cases := []struct {
		name   string
		site   Site
		use    Use
		reason string
	}{
		{"a security use", Site{File: "app/sign.py", Function: "sign", Algorithm: "RSA", Operation: "sign"}, Security, ""},
		{"the first check wins", Site{File: "tests/test_a.py", NotSecurity: true, Test: true}, NotSecurity, "the call says usedforsecurity=False"},
		{"a test file", Site{File: "tests/test_a.py", Test: true}, NotSecurity, "test file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, reason := Of(tc.site)
			assert.Equal(t, tc.use, u)
			assert.Equal(t, tc.reason, reason)
		})
	}
}
