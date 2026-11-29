package checks

import "github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"

// pickleChecks read pickle streams and the containers that hold them
// (FOU-709).
var pickleChecks []check.Check
