// Package artifact is the model artifact and its parts. A part is one typed
// piece of a model file, such as the weights, a chat template in the GGUF
// metadata or a pickle member of a torch zip. A check reads parts through
// views and never opens a file itself.
package artifact

import (
	"bytes"
	"errors"
	"io"
)

// Kind is the role of a part in a model.
type Kind string

const (
	Weights      Kind = "weights"
	ChatTemplate Kind = "chat-template"
	Tokenizer    Kind = "tokenizer"
	Config       Kind = "config"
	// Container holds other files, such as a 7z or an xz wrapper.
	Container Kind = "container"
)

// Format is the byte format of a part.
type Format string

const (
	FormatGGUF        Format = "gguf"
	FormatSafetensors Format = "safetensors"
	// FormatPyTorch is the format that a torch.save file name claims. Its
	// content is a zip or a legacy pickle, so it is never the content
	// format of a part.
	FormatPyTorch Format = "pytorch"
	FormatPickle  Format = "pickle"
	FormatZip     Format = "zip"
	Format7z      Format = "7z"
	FormatXZ      Format = "xz"
	FormatGzip    Format = "gzip"
	FormatBzip2   Format = "bzip2"
	FormatJSON    Format = "json"
	FormatText    Format = "text"

	// FormatZlib, FormatLZMA and FormatTar have a magic that is too short
	// or too far from the start to classify a file of any name. ByContent
	// leaves them out, and only the container view tells them apart.
	FormatZlib Format = "zlib"
	FormatLZMA Format = "lzma"
	FormatTar  Format = "tar"

	// FormatNumpy is a NumPy array file. An array of the object dtype
	// holds a pickle stream.
	FormatNumpy Format = "npy"
)

// Dialect is the variant of a format that a view needs to read a part:
// the template language of a chat template, or the record framing of a
// member of the legacy tar format of torch.save.
type Dialect string

const (
	DialectJinja      Dialect = "jinja"
	DialectGoTemplate Dialect = "go-template"
	// DialectTorchStorages is the storages member of a legacy torch tar: a
	// pickle of the count, a pickle and raw bytes for each storage, then a
	// pickle of the storage views.
	DialectTorchStorages Dialect = "torch-storages"
	// DialectTorchTensors is the tensors member of a legacy torch tar: a
	// pickle of the count, then a pickle and raw bytes for each tensor.
	DialectTorchTensors Dialect = "torch-tensors"
)

// Origin is the place of a part in the scanned tree.
type Origin struct {
	// Path is the slash path of the file in the target. Pull request mode
	// pairs the parts of the head and the base by it.
	Path string
	// Element is the place inside the file: a GGUF key, a JSON pointer or
	// a zip member. It is empty for a whole file.
	Element string
	// Offset is the start of the part in the root file when the part is a
	// byte range of the file, else -1. A range of a range counts from the
	// start of the file, not from its parent.
	Offset int64
}

// Part is one typed piece of a model. Its bytes load on demand.
type Part struct {
	Kind Kind
	// Format is the format of the content. Named is the format that the
	// file name claims. A check compares them to find a disguised file.
	Format  Format
	Named   Format
	Dialect Dialect
	Origin  Origin
	// Parent is the part that holds this part, or nil for a file.
	Parent *Part
	Size   int64
	open   func() (io.ReaderAt, error)
}

// Ref names the place in a signal and a finding key, as
// "model-Q4_K_M.gguf#tokenizer.chat_template".
func (o Origin) Ref() string {
	if o.Element == "" {
		return o.Path
	}
	return o.Path + "#" + o.Element
}

// Ref names the part, as Origin.Ref does.
func (p *Part) Ref() string { return p.Origin.Ref() }

// Open returns the bytes of the part. Every read charges b.
func (p *Part) Open(b *Budget) (*Blob, error) {
	r, err := p.open()
	if err != nil {
		return nil, err
	}
	return &Blob{r: r, size: p.Size, budget: b}, nil
}

// Range returns the part that is the byte range [off, off+n) of p, such
// as a chat template in the GGUF metadata. off counts from the start of
// p. A signal offset in the child then maps back into the file.
func (p *Part) Range(c Class, element string, off, n int64) *Part {
	return &Part{
		Kind: c.Kind, Format: c.Format, Named: c.Format, Dialect: c.Dialect, Parent: p, Size: n,
		Origin: Origin{Path: p.Origin.Path, Element: element, Offset: p.FileOffset(off)},
		open: func() (io.ReaderAt, error) {
			r, err := p.open()
			if err != nil {
				return nil, err
			}
			return io.NewSectionReader(r, off, n), nil
		},
	}
}

// FileOffset returns the offset in the root file of the byte off of p, or
// -1 when p holds decoded bytes, such as an inflated zip member, that are
// not in the file.
func (p *Part) FileOffset(off int64) int64 {
	switch {
	case p.Parent == nil:
		return off
	case p.Origin.Offset < 0:
		return -1
	}
	return p.Origin.Offset + off
}

// Decoded returns a part of p whose bytes vet decoded, such as a JSON
// string or an inflated zip member. It is not a byte range of the file.
func (p *Part) Decoded(c Class, element string, data []byte) *Part {
	return &Part{
		Kind: c.Kind, Format: c.Format, Named: c.Format, Dialect: c.Dialect, Parent: p, Size: int64(len(data)),
		Origin: Origin{Path: p.Origin.Path, Element: element, Offset: -1},
		open:   memory(data),
	}
}

// Memory returns a part of a file with its bytes in memory, classified by
// its content and its path. Tests use it.
func Memory(path string, data []byte) *Part {
	c := Classify(data, path)
	return &Part{
		Kind: c.Kind, Format: c.Format, Named: c.Named, Dialect: c.Dialect, Size: int64(len(data)),
		Origin: Origin{Path: path, Offset: -1}, open: memory(data),
	}
}

func memory(data []byte) func() (io.ReaderAt, error) {
	return func() (io.ReaderAt, error) { return bytes.NewReader(data), nil }
}

// Artifact is one model: the parts of its files. P0a reads one local file,
// so an artifact holds one file part.
type Artifact struct {
	Name  string
	Parts []*Part
	// Unread lists the files that vet could not give as parts. A scan of
	// an artifact with one is partly checked, never clean.
	Unread  []string
	closers []io.Closer
}

// Close closes the files of the artifact.
func (a *Artifact) Close() error {
	var errs []error
	for _, c := range a.closers {
		errs = append(errs, c.Close())
	}
	return errors.Join(errs...)
}
