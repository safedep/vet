package checks

import (
	"errors"
	"fmt"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/gguf"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/safetensors"
)

// TechniqueMalformedModelFile is the technique of a model file built to
// break a loader or a scanner.
const TechniqueMalformedModelFile = "malformed-model-file"

// malformedModelFile finds a header that breaks its format or a limit of
// vet, a key that the header holds twice, a GGUF chat template key that is
// not a string, and tensors that overlap or that are not aligned. Two loaders can read such a file in two ways, so a
// scanner and a loader can see different models.
var malformedModelFile = check.Check{
	Info: check.Info{
		ID:    "malformed-model-file",
		Title: "Model file that breaks its format",
		Description: "The header of the model file breaks the rules of its format, holds a field over a limit of vet, holds a key twice, holds a chat template that is not a string, " +
			"or gives tensors that overlap or that are not aligned. A strict loader rejects such a file, and another loader reads it in its own way. " +
			"An attacker builds such a file so that a scanner and a loader see different models. A file that ends early can also be a broken download.",
		Remediation: "Do not load the model. Get the model from its original publisher, and compare the sha256 of the file with the one that the publisher gives.",
		Technique:   TechniqueMalformedModelFile,
		Grade:       check.Evasive,
	},
	Formats: []artifact.Format{artifact.FormatGGUF, artifact.FormatSafetensors},
	Version: 2,
	Run: func(in *check.Input) ([]check.Signal, error) {
		file := fileNames[in.Part.Format]
		var l layout
		var err error
		if in.Part.Format == artifact.FormatGGUF {
			l, err = ggufLayout(in)
		} else {
			l, err = safetensorsLayout(in)
		}
		var fe *view.FormatError
		if errors.As(err, &fe) {
			s := check.Signal{At: check.At{Offset: fe.Offset, HasOffset: true, Key: "format"}, Title: "The " + file + " breaks its format: " + fe.Reason, Grade: check.Unknown, Proof: check.Structural}
			if fe.Limit {
				s.At.Key, s.Title, s.Grade = "limit", "The "+file+" has a header over the limits of vet: "+fe.Reason, check.Evasive
			}
			return []check.Signal{s}, nil
		}
		if err != nil {
			return nil, err
		}
		var out []check.Signal
		for _, d := range l.duplicates {
			out = append(out, check.Signal{At: check.At{Offset: d.offset, HasOffset: true, Key: "duplicate:" + d.name}, Title: fmt.Sprintf("The %s holds the %s twice", file, d.what), Grade: check.Evasive, Proof: check.Structural})
		}
		for _, m := range l.mistyped {
			out = append(out, check.Signal{
				At:    check.At{Offset: m.offset, HasOffset: true, Key: "template-type:" + m.name},
				Title: fmt.Sprintf("The %s holds the chat template key %q as a value of the type %s, not a string, so vet does not check it as a template", file, m.name, m.what),
				Grade: check.Evasive, Proof: check.Structural,
			})
		}
		if len(l.overlaps) > 0 {
			out = append(out, check.Signal{At: check.At{Key: "overlap"}, Title: fmt.Sprintf("The %s has %d tensors whose data starts inside another tensor, the first is %q", file, len(l.overlaps), l.overlaps[0]), Grade: check.Evasive, Proof: check.Structural})
		}
		if len(l.unaligned) > 0 {
			out = append(out, check.Signal{At: check.At{Key: "unaligned"}, Title: fmt.Sprintf("The %s has %d tensors that are not aligned, the first is %q", file, len(l.unaligned), l.unaligned[0]), Grade: check.Unknown, Proof: check.Structural})
		}
		return out, nil
	},
}

// keyFault is a key or a tensor of a header that the check reports. what
// names it in the title, or gives the type of a mistyped value.
type keyFault struct {
	name, what string
	offset     int64
}

// layout is the part of the view of a weights file that the check reads.
type layout struct {
	duplicates []keyFault
	// mistyped are the chat template keys that are not strings.
	mistyped            []keyFault
	overlaps, unaligned []string
}

func ggufLayout(in *check.Input) (layout, error) {
	f, err := gguf.Of(in.Views, in.Part)
	if err != nil {
		return layout{}, err
	}
	l := layout{overlaps: f.Overlaps, unaligned: f.Unaligned}
	for _, d := range f.Duplicates {
		what, key := fmt.Sprintf("key %q", d.Name), d.Name
		if d.Tensor {
			what, key = fmt.Sprintf("tensor %q", d.Name), "tensor:"+d.Name
		}
		l.duplicates = append(l.duplicates, keyFault{name: key, what: what, offset: d.Offset})
	}
	for _, kv := range f.MistypedTemplates() {
		l.mistyped = append(l.mistyped, keyFault{name: kv.Key, what: kv.Type.String(), offset: kv.Offset})
	}
	return l, nil
}

func safetensorsLayout(in *check.Input) (layout, error) {
	f, err := safetensors.Of(in.Views, in.Part)
	if err != nil {
		return layout{}, err
	}
	l := layout{overlaps: f.Overlaps}
	for _, k := range f.Duplicates {
		l.duplicates = append(l.duplicates, keyFault{name: k, what: fmt.Sprintf("key %q", k), offset: 8})
	}
	return l, nil
}
