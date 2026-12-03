package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

// maxHashed is the largest region that a structure check hashes. The hash
// of a larger region costs too much of the read budget.
const maxHashed = 16 << 20

// executables are the magics of a program that runs when a user or a
// dropper starts it.
var executables = []struct{ magic, what string }{
	{"MZ", "a Windows executable (MZ)"},
	{"\x7fELF", "a Linux executable (ELF)"},
	{"\xfe\xed\xfa\xce", "a macOS executable (Mach-O)"},
	{"\xfe\xed\xfa\xcf", "a macOS executable (Mach-O)"},
	{"\xce\xfa\xed\xfe", "a macOS executable (Mach-O)"},
	{"\xcf\xfa\xed\xfe", "a macOS executable (Mach-O)"},
	{"#!", "a script (#!)"},
}

var formatNames = map[artifact.Format]string{
	artifact.FormatGGUF: "a GGUF file", artifact.FormatSafetensors: "a safetensors file", artifact.FormatPickle: "a pickle stream",
	artifact.FormatZip: "a zip archive (PK)", artifact.Format7z: "a 7z archive", artifact.FormatXZ: "an xz stream",
	artifact.FormatGzip: "a gzip stream", artifact.FormatBzip2: "a bzip2 stream",
}

// fileNames name the weights formats that a structure check reads.
var fileNames = map[artifact.Format]string{artifact.FormatGGUF: "GGUF file", artifact.FormatSafetensors: "safetensors file"}

// label names what the first bytes of a region are, and grades it. An
// executable runs code, another file format is a file built to hide from a
// scanner, and other bytes are unknown.
func label(head []byte) (string, check.Grade) {
	for _, e := range executables {
		if bytes.HasPrefix(head, []byte(e.magic)) {
			return e.what, check.RunsCode
		}
	}
	if what, ok := formatNames[artifact.ByContent(head)]; ok {
		return what, check.Evasive
	}
	if len(bytes.Trim(head, "\x00")) == 0 {
		return "zero bytes", check.Unknown
	}
	return "bytes with no known magic", check.Unknown
}

// carrier returns the signal of a region of a part that no loader reads:
// its size, what its first bytes are, and its sha256. It never shows the
// bytes.
func carrier(in *check.Input, r view.Region, key, where string) (check.Signal, error) {
	file := fileNames[in.Part.Format]
	b, err := in.Part.Open(in.Views.Budget)
	if err != nil {
		return check.Signal{}, err
	}
	head := make([]byte, min(artifact.SniffLen, r.Len))
	if _, err := b.ReadAt(head, r.Offset); err != nil && !errors.Is(err, io.EOF) {
		return check.Signal{}, err
	}
	what, grade := label(head)
	visible := fmt.Sprintf("%d bytes at offset %d", r.Len, r.Offset)
	if r.Len <= maxHashed {
		h := sha256.New()
		if _, err := io.CopyBuffer(h, io.NewSectionReader(b, r.Offset, r.Len), make([]byte, 1<<20)); err != nil {
			return check.Signal{}, err
		}
		visible += ", sha256 " + hex.EncodeToString(h.Sum(nil))
	}
	return check.Signal{
		At:      check.At{Offset: r.Offset, HasOffset: true, Key: key},
		Title:   fmt.Sprintf("The %s has %d bytes %s, and they start as %s", file, r.Len, where, what),
		Visible: visible,
		Grade:   grade,
		Proof:   check.Structural,
	}, nil
}
