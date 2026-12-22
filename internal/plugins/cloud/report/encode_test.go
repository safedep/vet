package report

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/safedep/vet/v2/internal/golden"
	"github.com/safedep/vet/v2/plugin/plugintest"
	"github.com/safedep/vet/v2/report"
)

// sampleReport is the sample report with a header that names each field
// that the cloud report header carries.
func sampleReport() *plugintest.MemState {
	r := plugintest.SampleReport()
	h := *r.Header()
	h.Scan = report.ScanInfo{
		ID: "3f2a9c1d8e70", Kind: report.ScanKindScan, Mode: report.ScanModeDelta,
		Target: "https://x-access-token:***@github.com/acme/app", TargetKey: "git:github.com/acme/app",
		StartedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Continued: true, BaseRef: "origin/main",
		GitRef: "refs/heads/feature", GitSHA: "0123456789abcdef0123456789abcdef01234567",
		OriginURL: "https://github.com/acme/app", RepoPath: "apps/web",
		CI: &report.CIRun{Platform: "github", RunURL: "https://github.com/acme/app/actions/runs/99", PullRequest: 7},
		Reach: &report.ReachInfo{
			Level: report.ReachFunction, Status: report.ReachComputed, SymbolData: true,
			Symbols: &report.SymbolBundle{ID: "sym-1", SignedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Records: 12},
			Roots: &report.ReachRoots{Total: 2, List: []report.EntryPoint{
				{Function: "cmd/app/main.go//main", Kind: "main", File: "cmd/app/main.go", Line: 3},
				{Function: "api/handler.go//Serve", Kind: "framework", Rule: "net-http"},
			}},
			Sources:  &report.ReachSources{Found: 4, Missing: 1},
			Versions: map[string]string{"codeusage": "3", "reach": "2"},
		},
		Crypto: &report.CryptoInfo{Profile: "nsa-2026-12", RulesVersion: 4}, Preset: "cbom", Skipped: []string{"malysis"},
	}
	r.HeaderValue = &h
	t := *r.Trailer()
	t.Gate = report.Gate{Outcome: report.GateFail, FailOn: "high", Policy: ".github/vet/policy.yml", Rules: []string{"no-malware"}, FindingIDs: []string{"f-1", "f-2"}}
	r.TrailerValue = &t
	return r
}

// decode reads the frames of a cloud report.
func decode(t *testing.T, b []byte) []*cloudreportv1.CloudReportFrame {
	t.Helper()
	var frames []*cloudreportv1.CloudReportFrame
	r := bufio.NewReader(bytes.NewReader(b))
	for {
		f := &cloudreportv1.CloudReportFrame{}
		err := protodelim.UnmarshalFrom(r, f)
		if errors.Is(err, io.EOF) {
			return frames
		}
		require.NoError(t, err)
		frames = append(frames, f)
	}
}

// TestEncode holds the frames that SafeDep Cloud imports for the header,
// the records that describe the run and the trailer, field by field.
func TestEncode(t *testing.T) {
	var b bytes.Buffer
	h, err := encode(context.Background(), sampleReport(), &b)
	require.NoError(t, err)

	frames := decode(t, b.Bytes())
	require.NotEmpty(t, frames)
	assert.True(t, frames[0].HasHeader())
	assert.Equal(t, h.GetScanId(), frames[0].GetHeader().GetScanId(), "the upload sends the header of the stream")
	assert.Equal(t, "https://github.com/acme/app", frames[0].GetHeader().GetTarget(), "the target holds no token")
	last := frames[len(frames)-1].GetTrailer()
	assert.Equal(t, uint64(len(frames)-2), last.GetRecordCount(), "the record count counts the record frames only")

	var got []any
	for _, f := range frames {
		j, err := protojson.Marshal(f)
		require.NoError(t, err)
		var v any
		require.NoError(t, json.Unmarshal(j, &v))
		got = append(got, v)
	}
	golden.AssertJSON(t, filepath.Join("testdata", "frames.golden"), got)
}

// TestEncodeIsStable holds that one scan gives the same bytes, so a scan
// with the same records gives the same content digest.
func TestEncodeIsStable(t *testing.T) {
	var a, b bytes.Buffer
	_, err := encode(context.Background(), sampleReport(), &a)
	require.NoError(t, err)
	_, err = encode(context.Background(), sampleReport(), &b)
	require.NoError(t, err)
	assert.Equal(t, a.Bytes(), b.Bytes())
}

// TestEncodeSplitsTheEntryPoints holds that a long list of entry points
// takes more records, because one record holds at most 250 of them.
func TestEncodeSplitsTheEntryPoints(t *testing.T) {
	r := sampleReport()
	r.HeaderValue.Scan.Reach.Roots.List = make([]report.EntryPoint, 251)
	for i := range r.HeaderValue.Scan.Reach.Roots.List {
		r.HeaderValue.Scan.Reach.Roots.List[i] = report.EntryPoint{Function: "f", Kind: "main"}
	}
	var b bytes.Buffer
	_, err := encode(context.Background(), r, &b)
	require.NoError(t, err)

	var sizes []int
	for _, f := range decode(t, b.Bytes()) {
		if f.GetRecord().HasEntryPoints() {
			sizes = append(sizes, len(f.GetRecord().GetEntryPoints().GetList()))
		}
	}
	assert.Equal(t, []int{250, 1}, sizes)
}

// TestEncodeRefusesAFrameThatBreaksTheContract holds that vet sends nothing
// that SafeDep Cloud would refuse, such as a scan id that is not 12 hex
// characters.
func TestEncodeRefusesAFrameThatBreaksTheContract(t *testing.T) {
	r := sampleReport()
	r.HeaderValue.Scan.ID = "not-a-scan-id"
	_, err := encode(context.Background(), r, io.Discard)
	assert.ErrorContains(t, err, "breaks the rules of the contract")
}

// TestEncodeCutsAValueOverItsBound holds that a long value never stops the
// report. vet sends its first part, cut at a whole UTF-8 character, and a
// cut list keeps its count.
func TestEncodeCutsAValueOverItsBound(t *testing.T) {
	r := sampleReport()
	long := strings.Repeat("a", 65535) + "é" + "tail"
	r.DiagnosticList = []*report.Diagnostic{{Level: report.DiagnosticWarning, Code: "x", Message: long}}
	rules := make([]string, 1001)
	for i := range rules {
		rules[i] = "rule"
	}
	longName := strings.Repeat("r", 300)
	rules[0] = longName
	r.TrailerValue.Gate.Rules = rules
	r.HeaderValue.Scan.Preset = longName
	r.HeaderValue.Scan.Skipped = []string{longName}
	r.HeaderValue.Scan.Reach.Versions["reach"] = longName
	var b bytes.Buffer
	h, err := encode(context.Background(), r, &b)
	require.NoError(t, err)

	frames := decode(t, b.Bytes())
	// The reader refuses an upload whose stream header differs from the
	// header of Begin, so Begin must send the cut header.
	assert.True(t, proto.Equal(h, frames[0].GetHeader()), "encode returns the header that it wrote")
	assert.Len(t, h.GetPreset(), 256)
	// The other sinks of the scan read the same report after this sink.
	assert.Equal(t, longName, r.TrailerValue.Gate.Rules[0], "the cut leaves the vet report whole")
	assert.Equal(t, longName, r.HeaderValue.Scan.Skipped[0], "the cut leaves the vet report whole")
	assert.Equal(t, longName, r.HeaderValue.Scan.Reach.Versions["reach"], "the cut leaves the vet report whole")
	var msg string
	for _, f := range frames {
		if f.GetRecord().HasDiagnostic() {
			msg = f.GetRecord().GetDiagnostic().GetMessage()
		}
	}
	assert.Equal(t, strings.Repeat("a", 65535), msg, "the cut drops the character that does not fit whole")
	gate := frames[len(frames)-1].GetTrailer().GetGate()
	assert.Len(t, gate.GetRules(), 1000)
	assert.Equal(t, uint32(1001), gate.GetRuleCount())
}
