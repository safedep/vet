// Package report is the SafeDep Cloud report sink. It maps the vet report to
// the cloud report contract of safedep/api: a gzip stream of frames that
// SafeDep Cloud imports. It is the only vet package that imports that
// contract. --report cloud=PATH writes the stream to a file.
package report

import (
	"compress/gzip"
	"context"
	"io"

	"github.com/safedep/dry/usefulerror"

	"github.com/safedep/vet/v2/internal/plugins/internal/optschema"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// Name is the format name: --report cloud=PATH.
const Name = "cloud"

// CodeEndpointAudit is the error code of a cloud report of an endpoint
// audit. The command exits with code 2.
const CodeEndpointAudit = "usage_cloud_endpoint_audit"

// Options are the options of the sink, plugins.cloud.options.
type Options struct {
	// Project names the SafeDep Cloud project of the report.
	Project string `json:"project"`
}

// Sink writes the cloud report.
type Sink struct{ opts Options }

// New decodes the options.
func New(cfg plugin.Config) (plugin.Sink, error) {
	var o Options
	if err := cfg.Decode(&o); err != nil {
		return nil, err
	}
	return Sink{opts: o}, nil
}

// Write writes the cloud report as one gzip stream: the bytes that an
// upload sends.
func (Sink) Write(ctx context.Context, r plugin.Report, w io.Writer) error {
	if r.Header().Scan.Kind == report.ScanKindEndpoint {
		const msg = "the SafeDep Cloud report of an endpoint audit is not available yet"
		return usefulerror.NewUsefulError().
			WithCode(CodeEndpointAudit).
			WithHumanError(msg).
			WithHelp("Remove the cloud format from vet endpoint audit. vet scan writes a cloud report.").
			WithMsg(msg)
	}
	zw := gzip.NewWriter(w)
	if _, err := encode(ctx, r, zw); err != nil {
		return err
	}
	return zw.Close()
}

// OptionsSchema returns the JSON Schema of the options.
func (Sink) OptionsSchema() []byte { return optschema.Of(&Options{}) }
