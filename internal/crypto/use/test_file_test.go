package use

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTestFile(t *testing.T) {
	cases := []struct {
		site Site
		want bool
	}{
		{Site{File: "a_test.go", Test: true}, true},
		{Site{File: "a.go"}, false},
	}
	for _, tc := range cases {
		reason, ok := testFile.Run(tc.site)
		assert.Equal(t, tc.want, ok, tc.site.File)
		if ok {
			assert.Equal(t, "test file", reason)
		}
	}
}
