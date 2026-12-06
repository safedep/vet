package use

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDeclared(t *testing.T) {
	cases := []struct {
		site Site
		want bool
	}{
		{Site{NotSecurity: true}, true},
		{Site{}, false},
	}
	for _, tc := range cases {
		reason, ok := declared.Run(tc.site)
		assert.Equal(t, tc.want, ok)
		if ok {
			assert.Equal(t, "the call says usedforsecurity=False", reason)
		}
	}
}
