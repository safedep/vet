package scalibr

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/stretchr/testify/assert"
)

// prefixExtractor wants a file only when its first bytes start with
// prefix.
type prefixExtractor struct {
	filesystem.Extractor
	prefix string
}

func (e prefixExtractor) Sniff(_ string, head []byte) bool {
	return bytes.HasPrefix(head, []byte(e.prefix))
}

// wrapper hides the methods of an extractor, as a filter of the extractor
// set does.
type wrapper struct{ filesystem.Extractor }

func (w wrapper) Unwrap() filesystem.Extractor { return w.Extractor }

type plain struct{ filesystem.Extractor }

func TestSniffed(t *testing.T) {
	gguf := prefixExtractor{prefix: "GGUF"}
	other := plain{}
	opens := 0
	open := func(data string) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) {
			opens++
			return io.NopCloser(bytes.NewReader([]byte(data))), nil
		}
	}
	cases := []struct {
		name   string
		wanted []filesystem.Extractor
		open   func() (io.ReadCloser, error)
		want   []filesystem.Extractor
		opens  int
	}{
		{"no sniffer reads nothing", []filesystem.Extractor{other}, open("GGUF"), []filesystem.Extractor{other}, 0},
		{"a sniffer keeps a match", []filesystem.Extractor{gguf, other}, open("GGUF\x03"), []filesystem.Extractor{gguf, other}, 1},
		{"a sniffer drops other bytes", []filesystem.Extractor{gguf, other}, open("a,b,c\n"), []filesystem.Extractor{other}, 1},
		{"a wrapped sniffer drops other bytes", []filesystem.Extractor{wrapper{gguf}}, open(""), []filesystem.Extractor{}, 1},
		{"a read error keeps each extractor", []filesystem.Extractor{gguf}, func() (io.ReadCloser, error) {
			opens++
			return nil, errors.New("permission denied")
		}, []filesystem.Extractor{gguf}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opens = 0
			assert.Equal(t, tc.want, Sniffed(tc.wanted, "m.dat", tc.open))
			assert.Equal(t, tc.opens, opens)
		})
	}
}
