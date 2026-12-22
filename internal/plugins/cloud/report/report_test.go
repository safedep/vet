package report

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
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
		{name: "version and required", opts: map[string]any{"version": "main", "required": true}},
		{name: "required takes a bool", opts: map[string]any{"required": "yes"}, err: true},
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
			sink, ok := s.(*Sink)
			require.True(t, ok)
			assert.Equal(t, tc.opts["project"] != nil, sink.Project() != "")
			assert.Equal(t, tc.opts["required"] == true, sink.Required())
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
	for _, key := range []string{"project", "version", "required"} {
		assert.Contains(t, schema["properties"], key)
	}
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
// Tower importer test reads. It is a full scan, because SafeDep Cloud
// stores each item of a full scan and only the changes of a delta scan.
// The test compares the frames, not the compressed bytes, which a Go
// release can change.
func TestWriteWritesOneGzipStream(t *testing.T) {
	s, err := New(plugin.MapConfig(nil))
	require.NoError(t, err)
	var gz bytes.Buffer
	require.NoError(t, s.Write(context.Background(), fullSample(), &gz))
	path := filepath.Join("testdata", "sample.cloudreport.gz")
	if os.Getenv(golden.UpdateEnv) == "1" {
		require.NoError(t, os.WriteFile(path, gz.Bytes(), 0o644))
	}
	committed, err := os.ReadFile(path)
	require.NoError(t, err, "missing sample: run with %s=1", golden.UpdateEnv)

	var want bytes.Buffer
	_, err = encode(context.Background(), fullSample(), &want)
	require.NoError(t, err)
	assert.Equal(t, want.Bytes(), gunzip(t, gz.Bytes()), "Write writes the frames of the report")
	assert.Equal(t, want.Bytes(), gunzip(t, committed), "%s holds other frames: run with %s=1", path, golden.UpdateEnv)
	assert.Equal(t, cloudreportv1.ScanMode_SCAN_MODE_FULL, decode(t, want.Bytes())[0].GetHeader().GetScanMode())
}

// fullSample is the sample as a full scan of a push to a branch.
func fullSample() *plugintest.MemState {
	r := sampleReport()
	r.HeaderValue.Scan.Mode, r.HeaderValue.Scan.BaseRef = report.ScanModeFull, ""
	r.HeaderValue.Scan.CI.PullRequest = 0
	return r
}

// gunzip reads one gzip stream and checks that no byte follows it.
func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	r := bytes.NewReader(b)
	zr, err := gzip.NewReader(r)
	require.NoError(t, err)
	zr.Multistream(false)
	out, err := io.ReadAll(zr)
	require.NoError(t, err)
	assert.Zero(t, r.Len(), "no data after the gzip stream")
	return out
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
