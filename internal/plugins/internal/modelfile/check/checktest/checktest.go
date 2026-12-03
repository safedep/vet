// Package checktest runs model checks on synthetic parts in a table test,
// with no file system and no network. Put a builder of synthetic bytes for
// a format, such as a GGUF file or a pickle stream, in a file of its own
// here.
package checktest

import (
	"context"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/scan"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/split"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// limits are the limits of a test run.
var limits = artifact.Limits{Bytes: 64 << 20, Reads: 1 << 16}

// File returns the part of a file, classified by its content and its path.
func File(path string, data []byte) *artifact.Part { return artifact.Memory(path, data) }

// Template returns a chat template file in a dialect.
func Template(d artifact.Dialect, text string) *artifact.Part {
	p := artifact.Memory("chat_template.jinja", []byte(text))
	p.Dialect = d
	return p
}

// Run runs one check on an artifact of the parts, after the split of the
// built-in splitters.
func Run(c check.Check, parts ...*artifact.Part) *scan.Result {
	return scan.Run(context.Background(), view.NewSession(artifact.NewBudget(limits)), &artifact.Artifact{Name: "test", Parts: parts}, split.All(), []check.Check{c})
}

// Keys returns the At.Key of each signal, in order.
func Keys(r *scan.Result) []string {
	var out []string
	for _, s := range r.Signals {
		out = append(out, s.At.Key)
	}
	return out
}
