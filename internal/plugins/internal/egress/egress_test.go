package egress

import (
	"testing"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/safedep/vet/v2/model"
)

// TestSendsEachEcosystemOnPurpose lists the ecosystems whose package names
// leave the machine. A new ecosystem fails the test until its row says
// whether vet sends its names to SafeDep.
func TestSendsEachEcosystemOnPurpose(t *testing.T) {
	want := map[model.Ecosystem]bool{
		model.EcosystemNpm:               true,
		model.EcosystemPyPI:              true,
		model.EcosystemMaven:             true,
		model.EcosystemGo:                true,
		model.EcosystemCargo:             true,
		model.EcosystemRubyGems:          true,
		model.EcosystemNuGet:             true,
		model.EcosystemPackagist:         true,
		model.EcosystemPub:               true,
		model.EcosystemGitHubActions:     true,
		model.EcosystemTerraformProvider: true,
		model.EcosystemVSCode:            true,
		model.EcosystemOpenVSX:           true,
		model.EcosystemHuggingFace:       false,
	}
	for _, e := range model.Ecosystems() {
		t.Run(string(e), func(t *testing.T) {
			sends, ok := want[e]
			require.True(t, ok, "add %s to this table: decide whether vet sends its package names to SafeDep", e)
			assert.Equal(t, sends, sent[e])
		})
	}
}

// TestWire checks that Wire gives the raw name and version of a package
// whose ecosystem vet sends, and no wire form for another package.
func TestWire(t *testing.T) {
	cases := []struct {
		name string
		id   model.PackageVersion
		want *packagev1.PackageVersion
	}{
		{name: "sent", id: model.MustPackageVersion(model.EcosystemPyPI, "Django", "4.2"), want: model.MustPackageVersion(model.EcosystemPyPI, "Django", "4.2").RawProto()},
		{name: "kept on the machine", id: model.MustPackageVersion(model.EcosystemHuggingFace, "acme/private-model", "0123456")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pv, err := Wire(tc.id)
			if tc.want == nil {
				require.ErrorIs(t, err, ErrNotSent)
				assert.Nil(t, pv)
				return
			}
			require.NoError(t, err)
			assert.True(t, proto.Equal(tc.want, pv))
		})
	}
}
