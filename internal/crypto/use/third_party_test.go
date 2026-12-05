package use

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestThirdParty(t *testing.T) {
	cases := map[string]bool{
		"third_party/lib/md5.c":          true,
		"external/lib/md5.c":             true,
		"src/external/x.py":              false,
		"internal/auth/external/sign.go": false,
		"pkg/testdata/a.go":              true,
		"web/fixtures/keys.js":           true,
		"examples/sign/main.go":          true,
		"examples.go":                    false,
		"app/externals/x.py":             false,
		"app/sign.py":                    false,
		"vendor_examples/a.go":           false,
		"docs/example/sample.py":         false,
	}
	for file, want := range cases {
		reason, ok := thirdParty.Run(Site{File: file})
		assert.Equal(t, want, ok, file)
		if ok {
			assert.Equal(t, "third-party or example path", reason)
		}
	}
}
