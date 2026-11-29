// Package modelfile is the extractor of the model files of a target: the
// weights in the GGUF, safetensors, torch, pickle, joblib and NumPy formats,
// the chat templates and the tokenizer configs. It yields a manifest with
// no package for each one. The model control reads the file.
package modelfile

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path"
	"path/filepath"
	"strings"

	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"

	"github.com/safedep/vet/v2/internal/plugins/extractors/scalibr"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
)

// Name is the extractor name.
const Name = "model/file"

// headLen is the count of bytes that Extract reads. It holds the magic of
// each model format and the first line of a Git LFS pointer.
const headLen = 64

// CodeLFSPointer is the diagnostic code of a Git LFS pointer in place of a
// model file. vet checks no model bytes for it.
const CodeLFSPointer = "model_lfs_pointer"

// lfsSkip is the skip of each Git LFS pointer. It names no path, so the
// engine counts the pointers of a checkout in one diagnostic.
var lfsSkip = &scalibr.Skipped{
	Code:    CodeLFSPointer,
	Message: "vet checked no model bytes for a Git LFS pointer in place of a model file. Run git lfs pull before the scan",
}

// lfsPointer starts the text file that Git LFS commits in place of a
// large file. A checkout with no LFS has the pointer, not the model.
const lfsPointer = "version https://git-lfs.github.com/spec/v1"

// sniffed are the extensions of a file that can hold a renamed model.
// Extract keeps such a file only when its content is a GGUF file or a
// pickle stream.
var sniffed = map[string]bool{"": true, ".dat": true, ".data": true, ".model": true, ".weights": true}

// Extractor matches the model files of a target.
type Extractor struct{}

// New returns the extractor.
func New() filesystem.Extractor { return Extractor{} }

// Name of the extractor.
func (Extractor) Name() string { return Name }

// Version of the extractor.
func (Extractor) Version() int { return 0 }

// Requirements of the extractor.
func (Extractor) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }

// FileRequired reports a file that a model name claims, or a file with a
// name that a renamed model can have.
func (Extractor) FileRequired(api filesystem.FileAPI) bool {
	p := filepath.ToSlash(api.Path())
	return artifact.ByPath(p).Kind != "" || sniffed[strings.ToLower(path.Ext(p))]
}

// Extract yields no package. It reads only the first bytes of the file.
// A file with a sniffed name that holds no model and a .bin file with no
// model magic give scalibr.ErrNoManifest. A Git LFS pointer gives a skip
// that the report counts, so a checkout with no LFS does not read as
// checked.
func (Extractor) Extract(_ context.Context, in *filesystem.ScanInput) (inventory.Inventory, error) {
	head := make([]byte, headLen)
	n, err := io.ReadFull(in.Reader, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return inventory.Inventory{}, err
	}
	head = head[:n]
	if bytes.HasPrefix(head, []byte(lfsPointer)) {
		return inventory.Inventory{}, lfsSkip
	}
	if !isModel(filepath.ToSlash(in.Path), head) {
		return inventory.Inventory{}, scalibr.ErrNoManifest
	}
	return inventory.Inventory{}, nil
}

func isModel(p string, head []byte) bool {
	if len(head) == 0 {
		return false
	}
	named := artifact.ByPath(p)
	content := artifact.ByContent(head)
	switch {
	case named.Kind == "":
		return content == artifact.FormatGGUF || content == artifact.FormatPickle
	case strings.EqualFold(path.Ext(p), ".bin"):
		// Many tools write a .bin file. A torch file is a zip or a pickle
		// of protocol 2 or more, so its first bytes show a format.
		return content != ""
	}
	return true
}
