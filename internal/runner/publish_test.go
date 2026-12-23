package runner

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/engine"
	"github.com/safedep/vet/v2/internal/tui/output"
	"github.com/safedep/vet/v2/internal/view"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/plugin/plugintest"
	"github.com/safedep/vet/v2/report"
)

type fakePublisher struct {
	where    string
	err      error
	required bool
	calls    int
	// cancel runs in Publish, as a signal that arrives during the upload.
	cancel context.CancelFunc
}

func (*fakePublisher) Write(context.Context, plugin.Report, io.Writer) error { return nil }

func (p *fakePublisher) Publish(context.Context, plugin.Report) (string, error) {
	p.calls++
	if p.cancel != nil {
		p.cancel()
	}
	return p.where, p.err
}

func (p *fakePublisher) Required() bool { return p.required }

func captureTerminal(t *testing.T) *bytes.Buffer {
	t.Helper()
	var stdout, stderr bytes.Buffer
	output.SetWriters(&stdout, &stderr)
	output.SetMode(output.Plain)
	t.Cleanup(func() {
		output.SetMode(output.Rich)
		output.SetWriters(os.Stdout, os.Stderr)
	})
	return &stderr
}

func TestPublish(t *testing.T) {
	stderr := captureTerminal(t)

	ok := &fakePublisher{where: "https://example.com/c/1"}
	failed := &fakePublisher{err: errors.New("no token")}
	file := &fakePublisher{}
	err := publish(context.Background(), plugintest.SampleReport(), []engine.Output{
		{Format: "ok", Publish: true, Sink: ok},
		{Format: "failed", Publish: true, Sink: failed},
		{Format: "file", Path: "body.md", Sink: file},
	})
	require.NoError(t, err, "a failed publish is a warning")

	assert.Equal(t, 1, ok.calls)
	assert.Equal(t, 1, failed.calls)
	assert.Equal(t, 0, file.calls, "a file destination does not publish")
	assert.Contains(t, stderr.String(), "vet published the ok report to https://example.com/c/1")
	assert.Contains(t, stderr.String(), "--report failed: no token")
}

// TestRenderFailsOnARequiredPublish holds the exit code of a failed
// publish. A warning keeps the exit code of the gate. A required publish
// that fails exits 3, also when the gate fails: the report did not reach
// the place that the run must fill.
func TestRenderFailsOnARequiredPublish(t *testing.T) {
	cases := []struct {
		name     string
		gate     report.GateOutcome
		required bool
		want     int
	}{
		{"a warning and a passed gate", report.GatePass, false, app.ExitOK},
		{"a warning and a failed gate", report.GateFail, false, app.ExitGateFailed},
		{"a required publish and a passed gate", report.GatePass, true, app.ExitRuntime},
		{"a required publish and a failed gate", report.GateFail, true, app.ExitRuntime},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stderr := captureTerminal(t)
			r := plugintest.SampleReport()
			tr := *r.Trailer()
			tr.Gate = report.Gate{Outcome: tc.gate, FailOn: "high"}
			r.TrailerValue = &tr
			p := &fakePublisher{err: errors.New("SafeDep Cloud did not answer"), required: tc.required}

			err := Render(context.Background(), r, view.NewScan(view.Options{Saved: true}), []engine.Output{{Format: "cloud", Publish: true, Sink: p}})
			assert.Equal(t, tc.want, app.ExitCode(err))
			if tc.required {
				assert.EqualError(t, err, "--report cloud: SafeDep Cloud did not answer")
				assert.NotContains(t, stderr.String(), "--report cloud:", "the error is not also a warning")
			} else {
				assert.Contains(t, stderr.String(), "--report cloud: SafeDep Cloud did not answer")
			}
		})
	}
}

// TestRenderReturnsAnOptionalPublishThatASignalStops holds that Ctrl-C during
// an optional publish ends the run with an error. As a warning, Render would
// return nil and vet would exit 0 after the signal.
func TestRenderReturnsAnOptionalPublishThatASignalStops(t *testing.T) {
	captureTerminal(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &fakePublisher{err: context.Canceled, cancel: cancel}

	err := Render(ctx, plugintest.SampleReport(), view.NewScan(view.Options{Saved: true}), []engine.Output{{Format: "cloud", Publish: true, Sink: p}})
	assert.ErrorIs(t, err, context.Canceled)
}
