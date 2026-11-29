// Package egress holds the ecosystems whose package names vet sends to
// SafeDep: the Insights and Threat Intel enrichers, and the inventory of
// vet endpoint audit. A package name can be private. With no credentials,
// the enrichers send it to the community service, anonymously.
package egress

import "github.com/safedep/vet/v2/model"

// sent is an allow list, so a new ecosystem stays on the machine until a
// change adds it here. TestSendsEachEcosystemOnPurpose fails until that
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
	// Decision D3: a model name can name a private model, and no SafeDep
	// service has data for a model yet.
	model.EcosystemHuggingFace: false,
}

// Sends reports whether vet may send the name of a package of the ecosystem
// to SafeDep.
func Sends(e model.Ecosystem) bool { return sent[e] }
