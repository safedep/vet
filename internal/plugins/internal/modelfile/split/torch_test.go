package split

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
)

const pkl = "\x80\x02}q\x00."

func TestTorchSplitter(t *testing.T) {
	var zbuf bytes.Buffer
	w := zip.NewWriter(&zbuf)
	for _, name := range []string{"archive/data.pkl", "archive/version", "archive/data/0"} {
		f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		require.NoError(t, err)
		_, err = f.Write([]byte(pkl))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	var zl bytes.Buffer
	zw := zlib.NewWriter(&zl)
	_, err := zw.Write(zbuf.Bytes())
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	cases := []struct {
		name string
		file *artifact.Part
		want []string
		errs int
	}{
		{"torch zip", artifact.Memory("m.pt", zbuf.Bytes()), []string{"m.pt", "m.pt#archive/data.pkl"}, 0},
		{"zip in a zlib wrapper", artifact.Memory("m.joblib", zl.Bytes()), []string{"m.joblib", "m.joblib#zlib", "m.joblib#zlib/archive/data.pkl"}, 0},
		{"raw pickle", artifact.Memory("m.pkl", []byte(pkl)), []string{"m.pkl"}, 0},
		{"7z", artifact.Memory("m.pt", []byte("7z\xbc\xaf\x27\x1c\x00\x04")), []string{"m.pt"}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 1 << 20, Reads: 100}))
			parts, errs := Expand(s, []*artifact.Part{tc.file}, All())
			assert.Equal(t, tc.want, refs(parts))
			assert.Len(t, errs, tc.errs)
		})
	}
}
