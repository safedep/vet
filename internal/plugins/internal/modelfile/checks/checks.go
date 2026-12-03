// Package checks is the list of the built-in model checks. A check is one
// file in this package and one entry in the list of its family. Each family
// keeps its list in its own file, so two changes that add checks to
// different families touch different files.
package checks

import (
	"slices"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
)

// All returns the checks in the order that the model control runs them.
func All() []check.Check {
	return slices.Concat(templateChecks, pickleChecks, structureChecks)
}
