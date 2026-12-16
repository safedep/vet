package inventory

import (
	"testing"

	"github.com/safedep/dry/cloud/cloudtarget"
	"github.com/stretchr/testify/assert"
)

// TestLogURL guards the log of an older vet. A shared managed file that
// names the default API must keep the log of cloud.endpoints.api, or the
// events that wait there never go out.
func TestLogURL(t *testing.T) {
	cases := []struct {
		name string
		api  API
		want string
	}{
		{"no file address", API{URL: "https://api.safedep.io"}, "https://api.safedep.io"},
		{"user cloud file", API{URL: "http://stub:1", Target: cloudtarget.Target{DataPlaneAddr: "api.safedep.io:443", DataPlaneAddrSource: cloudtarget.SourceDefault}}, "http://stub:1"},
		{"default port", API{URL: "http://stub:1", Target: cloudtarget.Target{DataPlaneAddr: "api.safedep.io:443", DataPlaneAddrSource: cloudtarget.SourceManagedFile}}, "https://api.safedep.io"},
		{"other port", API{URL: "http://stub:1", Target: cloudtarget.Target{DataPlaneAddr: "api.acme.example:8443", DataPlaneAddrSource: cloudtarget.SourceManagedFile}}, "https://api.acme.example:8443"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.api.logURL())
		})
	}
}
