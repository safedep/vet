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

	"github.com/safedep/vet/v2/internal/gitbase"
	"github.com/safedep/vet/v2/internal/plugins/extractors/scalibr"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
)

// Name is the extractor name.
const Name = "model/file"

// CodeLFSPointer is the diagnostic code of a Git LFS pointer in place of a
// model file. vet checks no model bytes for it.
const CodeLFSPointer = "model_lfs_pointer"

// lfsSkip is the skip of each Git LFS pointer in place of a model file.
// It names no path, so the engine counts the pointers of a checkout in one
// diagnostic.
var lfsSkip = &scalibr.Skipped{
	Code:    CodeLFSPointer,
	Message: "vet checked no model bytes for a Git LFS pointer in place of a model file. Run git lfs pull before the scan",
}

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
func (Extractor) Version() int { return 1 }

// Requirements of the extractor.
func (Extractor) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }

// FileRequired reports a file that a model name claims, or a file with a
// name that a renamed model can have.
func (Extractor) FileRequired(api filesystem.FileAPI) bool {
	p := filepath.ToSlash(api.Path())
	return artifact.ByPath(p).Kind != "" || sniffed[strings.ToLower(path.Ext(p))]
}

// Sniff reports whether Extract gives a manifest or a skip for a file with
// the first bytes head. A file with a sniffed name gives one only when its
// content is a GGUF file or a pickle stream, and a .bin file only when its
// first bytes show a model format. A file that a model format or a model
// file name claims gives one also when it is empty, so that the model
// control reports its short header. A Git LFS pointer gives a skip only
// when its path claims a model, because a pointer of ordinary data with a
// sniffed name, such as cities.dat, is not a skipped model.
func (Extractor) Sniff(p string, head []byte) bool {
	if bytes.HasPrefix(head, []byte(gitbase.LFSVersion)) {
		return artifact.ByPath(p).Kind != ""
	}
	return isModel(p, head)
}

// Extract yields no package. It reads only the first bytes of the file.
// A file that Sniff does not want gives scalibr.ErrNoManifest. A Git LFS
// pointer of a model gives a skip that the report counts, so a checkout
// with no LFS does not read as checked.
func (e Extractor) Extract(_ context.Context, in *filesystem.ScanInput) (inventory.Inventory, error) {
	head := make([]byte, scalibr.SniffLen)
	n, err := io.ReadFull(in.Reader, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return inventory.Inventory{}, err
	}
	head = head[:n]
	switch p := filepath.ToSlash(in.Path); {
	case !e.Sniff(p, head):
		return inventory.Inventory{}, scalibr.ErrNoManifest
	case bytes.HasPrefix(head, []byte(gitbase.LFSVersion)):
		return inventory.Inventory{}, lfsSkip
	}
	return inventory.Inventory{}, nil
}

func isModel(p string, head []byte) bool {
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
