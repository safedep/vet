// Package split gives the parts that a part holds: the chat template in
// the GGUF metadata, the chat template in tokenizer_config.json, and the
// pickle members of a torch zip. A splitter reads the part through a view,
// so the split step and the checks share one parse.
package split

import (
	"fmt"
	"slices"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// maxDepth is the deepest part that Expand splits, so a zip in a zip in a
// zip cannot make the split step run without end.
const maxDepth = 3

// Splitter gives the parts that one kind of part holds.
type Splitter struct {
	Name string
	// Accepts reports whether the splitter reads the part.
	Accepts func(*artifact.Part) bool
	// Split returns the parts that the part holds. Give each child with
	// artifact.Part.Range, or with Decoded when vet decoded its bytes. A
	// child keeps the path of its parent and names its place in Element.
	Split func(*view.Session, *artifact.Part) ([]*artifact.Part, error)
}

// All returns the splitters of the model checks. Each format family keeps
// its own list in its own file, so two changes that add splitters touch
// different files.
func All() []Splitter {
	return slices.Concat(ggufSplitters, tokenizerSplitters, torchSplitters)
}

// Expand returns the parts and each part that they hold, depth first. A
// part that a splitter cannot read stays, with an error for the
// diagnostics.
func Expand(s *view.Session, parts []*artifact.Part, splitters []Splitter) ([]*artifact.Part, []error) {
	var out []*artifact.Part
	var errs []error
	var walk func(p *artifact.Part, depth int)
	walk = func(p *artifact.Part, depth int) {
		out = append(out, p)
		if depth >= maxDepth {
			return
		}
		for _, sp := range splitters {
			if !sp.Accepts(p) {
				continue
			}
			kids, err := safeSplit(sp, s, p)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s split of %s: %w", sp.Name, p.Ref(), err))
			}
			for _, k := range kids {
				walk(k, depth+1)
			}
		}
	}
	for _, p := range parts {
		walk(p, 0)
	}
	return out, errs
}

// safeSplit runs a splitter and turns a panic into an error. A splitter
// reads hostile bytes, and a bug in one must not stop the scan.
func safeSplit(sp Splitter, s *view.Session, p *artifact.Part) (kids []*artifact.Part, err error) {
	defer func() {
		if v := recover(); v != nil {
			kids, err = nil, fmt.Errorf("the splitter stopped: %v", v)
		}
	}()
	return sp.Split(s, p)
}
