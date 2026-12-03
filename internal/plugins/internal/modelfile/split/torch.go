package split

import (
	"errors"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/container"
)

// torchSplitters give the pickle streams that a container holds: the
// members of a torch zip or an npz, the object array of a NumPy file, and
// the stream in a joblib wrapper. A member that vet could not read is an
// error, so the scan is partly checked.
var torchSplitters = []Splitter{{
	Name:    "pickle-container",
	Accepts: container.Applies,
	Split: func(s *view.Session, p *artifact.Part) ([]*artifact.Part, error) {
		a, err := container.Of(s, p)
		if err != nil {
			return nil, err
		}
		return a.Parts(p), errors.Join(a.Problems...)
	},
}}
