package report

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"

	"github.com/safedep/dry/usefulerror"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/golden"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/plugin/plugintest"
	"github.com/safedep/vet/v2/report"
)

func TestOptions(t *testing.T) {
	cases := []struct {
		name string
		opts map[string]any
		err  bool
	}{
		{name: "no options"},
		{name: "project", opts: map[string]any{"project": "web"}},
		{name: "the upload option is gone", opts: map[string]any{"upload": true}, err: true},
		{name: "unknown option", opts: map[string]any{"bucket": "x"}, err: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(plugin.MapConfig(tc.opts))
			if tc.err {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, s)
		})
	}
}

func TestOptionsSchema(t *testing.T) {
	s, err := New(plugin.MapConfig(nil))
	require.NoError(t, err)
	sc, ok := s.(plugin.Schemer)
	require.True(t, ok)
	var schema map[string]any
	require.NoError(t, json.Unmarshal(sc.OptionsSchema(), &schema))
	assert.Contains(t, schema["properties"], "project")
	assert.NotContains(t, schema["properties"], "upload")
}

func TestConformance(t *testing.T) {
	s, err := New(plugin.MapConfig(nil))
	require.NoError(t, err)
	assert.NotNil(t, plugintest.TestSink(t, s, sampleReport()))
}

// TestWriteWritesOneGzipStream holds the file of --report cloud=PATH. It
// holds the bytes that an upload sends: one gzip stream of the frames, with
// no byte after it, because SafeDep Cloud refuses any data after the
// trailer. testdata/sample.cloudreport.gz is the sample that the Control
// Tower importer test reads.
func TestWriteWritesOneGzipStream(t *testing.T) {
	s, err := New(plugin.MapConfig(nil))
	require.NoError(t, err)
	var gz bytes.Buffer
	require.NoError(t, s.Write(context.Background(), sampleReport(), &gz))
	golden.Assert(t, filepath.Join("testdata", "sample.cloudreport.gz"), gz.Bytes())

	zr, err := gzip.NewReader(&gz)
	require.NoError(t, err)
	zr.Multistream(false)
	frames, err := io.ReadAll(zr)
	require.NoError(t, err)
	assert.Zero(t, gz.Len(), "no data after the gzip stream")

	var want bytes.Buffer
	_, err = encode(context.Background(), sampleReport(), &want)
	require.NoError(t, err)
	assert.Equal(t, want.Bytes(), frames)
}

// TestWriteRefusesAnEndpointAudit holds that vet endpoint audit does not
// write a cloud report that SafeDep Cloud cannot place yet.
func TestWriteRefusesAnEndpointAudit(t *testing.T) {
	r := sampleReport()
	r.HeaderValue.Scan.Kind = report.ScanKindEndpoint
	s, err := New(plugin.MapConfig(nil))
	require.NoError(t, err)
	var out bytes.Buffer
	err = s.Write(context.Background(), r, &out)
	ue, ok := usefulerror.AsUsefulError(err)
	require.True(t, ok)
	assert.Equal(t, CodeEndpointAudit, ue.Code())
	assert.Equal(t, app.ExitUsage, app.ExitCode(err))
	assert.Zero(t, out.Len())
}
