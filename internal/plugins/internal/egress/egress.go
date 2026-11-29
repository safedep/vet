// Package egress decides which package names vet sends to SafeDep: the
// Insights and Threat Intel enrichers, and the inventory of vet endpoint
// audit. A package name can be private. With no credentials, the enrichers
// send it to the community service, anonymously.
//
// Wire is the only place outside model that builds the wire form of a
// package (TestWireFormGoesThroughEgress), so no sender can skip the
// decision.
package egress

import (
	"errors"
	"fmt"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"

	"github.com/safedep/vet/v2/model"
)

// ErrNotSent means that vet keeps the package names of the ecosystem on the
// machine.
var ErrNotSent = errors.New("vet does not send the package names of the ecosystem to SafeDep")

// sent is the decision table for each ecosystem. vet does not send an
// ecosystem with no row, so a new ecosystem stays on the machine until a
// change adds its row. TestSendsEachEcosystemOnPurpose fails until that
// change decides.
var sent = map[model.Ecosystem]bool{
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
	// FOU-690 decides whether vet may send the name of a private model to
	// SafeDep. Until that decision, vet keeps each model name on the
	// machine, because a model name can name a private model.
	model.EcosystemHuggingFace: false,
}

// Wire returns the wire form of a package for a SafeDep API: the raw name
// and version, as the manifest writes them. The service folds them under
// its own rule. Wire returns ErrNotSent when vet keeps the names of the
// ecosystem on the machine.
func Wire(id model.PackageVersion) (*packagev1.PackageVersion, error) {
	if !sent[id.Ecosystem()] {
		return nil, fmt.Errorf("%w: %s", ErrNotSent, id.Ecosystem())
	}
	return id.RawProto(), nil
}
