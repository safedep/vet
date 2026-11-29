package checks

import (
	"archive/zip"
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check/checktest"
)

func torchZip(t *testing.T, names ...string) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, n := range names {
		f, err := w.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Store})
		require.NoError(t, err)
		_, err = f.Write(checktest.Pickle("collections.OrderedDict"))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func TestEvasiveModelArchive(t *testing.T) {
	clean := torchZip(t, "archive/data.pkl")
	cases := []struct {
		name    string
		file    string
		data    []byte
		want    []string
		partial bool
	}{
		{"clean torch zip", "m.pt", clean, nil, false},
		{"duplicate names", "m.pt", torchZip(t, "archive/data.pkl", "archive/data.pkl"), []string{"duplicate-name:archive/data.pkl"}, false},
		{"bytes before the zip", "m.pt", append([]byte("junk"), clean...), []string{"prepended-data:"}, false},
		{"7z wrapper", "m.pt", []byte("7z\xbc\xaf\x27\x1c\x00\x04"), []string{"wrapper:7z"}, true},
		{"xz wrapper", "m.joblib", []byte("\xfd7zXZ\x00\x00\x04"), nil, true},
		{"lzma wrapper", "m.joblib", []byte("\x5d\x00\x00\x80\x00\xff\xff"), nil, true},
		{"raw pickle", "m.pkl", checktest.Pickle("collections.OrderedDict"), nil, false},
		{"gguf file", "m.gguf", weights().Bytes(), nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := checktest.Run(evasiveModelArchive, checktest.File(tc.file, tc.data))
			assert.Equal(t, tc.want, checktest.Keys(r))
			assert.Equal(t, tc.partial, r.Partial, r.Diagnostics)
		})
	}
}
