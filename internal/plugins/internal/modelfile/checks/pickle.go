package checks

import "github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"

// pickleChecks read pickle streams and the containers that hold them
// (FOU-709). The container shapes are a check of their own: they show a
// file built to evade a scanner even when each pickle in it is clean, and
// the control can promote them apart from the pickle grades.
var pickleChecks = []check.Check{unsafePickle, evasiveModelArchive}
