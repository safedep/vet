package checks

import (
	"fmt"
	"slices"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/gguf"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/safetensors"
)

// TechniqueModelPayloadCarrier is the technique of a model file that
// carries bytes that its loader ignores (MITRE ATT&CK T1027.009).
const TechniqueModelPayloadCarrier = "model-payload-carrier"

// minWeights is the smallest weights file that the check takes as a real
// model. The Pluto campaign used a safetensors file of 42 bytes as a
// decoy.
const minWeights = 1024

// compatible are the content formats that a file name may hold. A torch
// file is a zip or a legacy pickle, and joblib and pandas compress a
// pickle with gzip, bzip2 or zip.
var compatible = map[artifact.Format][]artifact.Format{
	artifact.FormatGGUF:        {artifact.FormatGGUF},
	artifact.FormatSafetensors: {artifact.FormatSafetensors},
	artifact.FormatPyTorch:     {artifact.FormatZip, artifact.FormatPickle},
	artifact.FormatPickle:      {artifact.FormatPickle, artifact.FormatZip, artifact.FormatGzip, artifact.FormatBzip2},
	artifact.FormatJSON:        {artifact.FormatJSON},
	artifact.FormatText:        {artifact.FormatText},
}

// modelPayloadCarrier finds the room for a payload in a model file: bytes
// after the tensor data, bytes between tensors, a weights file with no
// tensors or of a few bytes, and a content that does not match the file
// name, such as a 7z archive with the name of a torch file.
var modelPayloadCarrier = check.Check{
	Info: check.Info{
		ID:    "model-payload-carrier",
		Title: "Model file that carries bytes that its loader ignores",
		Description: "The model file holds bytes that its loader does not read: bytes after the tensor data, bytes between tensors that the alignment does not need, " +
			"or content of another format than its name claims, such as a 7z or an xz archive. " +
			"A weights file with no tensors, or of a few bytes, is a decoy. " +
			"An attacker hides a payload in such bytes, and a second stage, such as a poisoned chat template, reads it. " +
			"vet does not unpack a 7z or an xz archive, and an attacker uses one to hide a model file from scanners. " +
			"The technique is MITRE ATT&CK T1027.009.",
		Remediation: "Do not load the model. Get the model from its original publisher, and compare the sha256 of the file with the one that the publisher gives.",
		Technique:   TechniqueModelPayloadCarrier,
		Grade:       check.RunsCode,
	},
	Version: 1,
	Run: func(in *check.Input) ([]check.Signal, error) {
		var out []check.Signal
		if s, ok := disguise(in.Part); ok {
			out = append(out, s)
		}
		var regions []region
		var tensors int
		switch in.Part.Format {
		case artifact.FormatGGUF:
			f, err := gguf.Of(in.Views, in.Part)
			if err != nil {
				return out, err
			}
			tensors = len(f.Tensors)
			regions = layoutRegions(f.Trailing(), f.Gaps, "after the tensor data", "between tensors past the alignment")
		case artifact.FormatSafetensors:
			f, err := safetensors.Of(in.Views, in.Part)
			if err != nil {
				return out, err
			}
			tensors = len(f.Tensors)
			regions = layoutRegions(f.Trailing, f.Gaps, "after the tensor data", "between tensors")
		default:
			return out, nil
		}
		file := fileNames[in.Part.Format]
		switch {
		case tensors == 0:
			out = append(out, check.Signal{At: check.At{Key: "no-tensors"}, Title: "The " + file + " holds no tensors", Grade: check.Unknown, Proof: check.Structural})
		case in.Part.Size < minWeights:
			out = append(out, check.Signal{At: check.At{Key: "small"}, Title: fmt.Sprintf("The %s has only %d bytes", file, in.Part.Size), Grade: check.Unknown, Proof: check.Structural})
		}
		for _, r := range regions {
			s, err := carrier(in, r.Region, r.key, r.where)
			if err != nil {
				return out, err
			}
			out = append(out, s)
		}
		return out, nil
	},
}

type region struct {
	view.Region
	key, where string
}

func layoutRegions(trailing view.Region, gaps []view.Region, afterData, between string) []region {
	var out []region
	if trailing.Len > 0 {
		out = append(out, region{trailing, "trailing", afterData})
	}
	for i, g := range gaps {
		out = append(out, region{g, fmt.Sprintf("gap:%d", i+1), between})
	}
	return out
}

// disguise reports a file whose content does not match its name, and a
// 7z or xz wrapper, which vet does not unpack.
func disguise(p *artifact.Part) (check.Signal, bool) {
	if p.Parent != nil {
		return check.Signal{}, false
	}
	if p.Format == artifact.Format7z || p.Format == artifact.FormatXZ {
		return check.Signal{
			At:    check.At{Key: "wrapper:" + string(p.Format)},
			Title: fmt.Sprintf("The file is %s, which vet does not unpack. An attacker wraps a model file in it to hide it from scanners", formatNames[p.Format]),
			Grade: check.Evasive, Proof: check.Structural,
		}, true
	}
	allowed, named := compatible[p.Named]
	if !named || slices.Contains(allowed, p.Format) {
		return check.Signal{}, false
	}
	return check.Signal{
		At:    check.At{Key: fmt.Sprintf("magic:%s:%s", p.Named, p.Format)},
		Title: fmt.Sprintf("The file name claims the %s format, but the content is %s", p.Named, formatNames[p.Format]),
		Grade: check.Evasive, Proof: check.Structural,
	}, true
}
