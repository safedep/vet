package egress

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
			assert.Equal(t, sends, Sends(e))
		})
	}
	assert.False(t, Sends("nope"))
}
