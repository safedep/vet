package checks

import "github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"

// structureChecks read the layout of a model file: bytes after the declared
// data, a magic that does not match the name, and fields out of bounds
// (FOU-708).
var structureChecks = []check.Check{modelPayloadCarrier, malformedModelFile}
