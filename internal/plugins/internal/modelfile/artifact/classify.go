package artifact

import (
	"bytes"
	"encoding/binary"
	"path"
	"strings"
)

// Class is the kind, the formats and the dialect of a file.
type Class struct {
	Kind Kind
	// Format is the format of the content, and Named the format that the
	// file name claims.
	Format  Format
	Named   Format
	Dialect Dialect
}

// SniffLen is the count of bytes at the start of a file that ByContent
// reads.
const SniffLen = 16

// MaxSafetensorsHeader is the reference limit of the header of the
// safetensors library: 100,000,000 bytes. ByContent takes no longer header
// as safetensors, and the safetensors view gives a FormatError with Limit
// set for one. A real header holds a few MiB at most.
const MaxSafetensorsHeader = 100_000_000

var magics = []struct {
	prefix string
	format Format
}{
	{"GGUF", FormatGGUF},
	{"PK\x03\x04", FormatZip},
	{"PK\x05\x06", FormatZip},
	{"7z\xbc\xaf\x27\x1c", Format7z},
	{"\xfd7zXZ\x00", FormatXZ},
	{"\x1f\x8b", FormatGzip},
	{"\x93NUMPY", FormatNumpy},
}

// ByContent returns the format of the first bytes of a file, or "" when
// they show none. A pickle of protocol 0 or 1 has no magic, so its name
// decides.
func ByContent(head []byte) Format {
	for _, m := range magics {
		if bytes.HasPrefix(head, []byte(m.prefix)) {
			return m.format
		}
	}
	switch {
	case len(head) >= 4 && string(head[:3]) == "BZh" && head[3] >= '1' && head[3] <= '9':
		return FormatBzip2
	case len(head) >= 2 && head[0] == 0x80 && head[1] >= 2 && head[1] <= 5:
		return FormatPickle
	case len(head) >= 9 && head[8] == '{':
		if n := binary.LittleEndian.Uint64(head); n >= 2 && n <= MaxSafetensorsHeader {
			return FormatSafetensors
		}
	}
	return ""
}

var byName = map[string]Class{
	"tokenizer_config.json": {Kind: Tokenizer, Named: FormatJSON},
	"chat_template.json":    {Kind: Config, Named: FormatJSON},
	"chat_template.jinja":   {Kind: ChatTemplate, Named: FormatText, Dialect: DialectJinja},
}

var byExt = map[string]Class{
	".gguf":        {Kind: Weights, Named: FormatGGUF},
	".safetensors": {Kind: Weights, Named: FormatSafetensors},
	".bin":         {Kind: Weights, Named: FormatPyTorch},
	".pt":          {Kind: Weights, Named: FormatPyTorch},
	".pth":         {Kind: Weights, Named: FormatPyTorch},
	".ckpt":        {Kind: Weights, Named: FormatPyTorch},
	".pkl":         {Kind: Weights, Named: FormatPickle},
	".pickle":      {Kind: Weights, Named: FormatPickle},
	".joblib":      {Kind: Weights, Named: FormatPickle},
	".dill":        {Kind: Weights, Named: FormatPickle},
	".npy":         {Kind: Weights, Named: FormatNumpy},
	".npz":         {Kind: Weights, Named: FormatZip},
}

// ByPath returns the class that the slash path of a file claims. Format is
// empty: only the content gives it.
func ByPath(p string) Class {
	base := path.Base(p)
	if c, ok := byName[base]; ok {
		return c
	}
	return byExt[strings.ToLower(path.Ext(base))]
}

// Classify returns the class of a file from its first bytes and its path.
// The content decides the format. The path decides the kind, and the
// format when the content shows none. A file that only its content shows
// as a model format gets a kind from the content.
func Classify(head []byte, p string) Class {
	c := ByPath(p)
	c.Format = ByContent(head)
	if c.Format == "" {
		c.Format = c.Named
		if c.Named == FormatPyTorch {
			c.Format = FormatPickle
		}
	}
	if c.Kind == "" {
		c.Kind = kindOf(c.Format)
	}
	return c
}

func kindOf(f Format) Kind {
	switch f {
	case FormatGGUF, FormatSafetensors, FormatPickle, FormatNumpy:
		return Weights
	case FormatZip, Format7z, FormatXZ, FormatGzip, FormatBzip2:
		return Container
	}
	return ""
}
