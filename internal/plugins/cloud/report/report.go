// Package report is the SafeDep Cloud report sink. It maps the vet report to
// the cloud report contract of safedep/api: a gzip stream of frames that
// SafeDep Cloud imports. It is the only vet package that imports that
// contract. --report cloud=PATH writes the stream to a file, and --report
// cloud sends it to SafeDep Cloud.
package report

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	controltowerv1grpc "buf.build/gen/go/safedep/api/grpc/go/safedep/services/controltower/v1/controltowerv1grpc"
	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"

	"github.com/safedep/vet/v2/internal/credentials"
	"github.com/safedep/vet/v2/internal/plugins/internal/grpcdial"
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
	// Project names the SafeDep Cloud project of the report. Without it,
	// SafeDep Cloud names the project by the origin of the repository.
	Project string `json:"project"`
	// Version names the project version. Without it, SafeDep Cloud takes
	// the branch, the tag or the pull request of the scan.
	Version string `json:"version"`
	// Required makes a failed upload fail the run with exit code 3.
	// Without it, a failed upload is a warning.
	Required bool `json:"required"`
}

// Target is the SafeDep Cloud of an upload: the API and the credentials of
// the run.
type Target struct {
	APIURL string
	Creds  *credentials.Result
}

// Sink writes the cloud report, and sends it once the runner binds it to
// SafeDep Cloud.
type Sink struct {
	opts   Options
	target *Target
}

// New decodes the options.
func New(cfg plugin.Config) (plugin.Sink, error) {
	var o Options
	if err := cfg.Decode(&o); err != nil {
		return nil, err
	}
	return &Sink{opts: o}, nil
}

// Project returns the project option.
func (s *Sink) Project() string { return s.opts.Project }

// Required reports whether a failed upload fails the run.
func (s *Sink) Required() bool { return s.opts.Required }

// Bind gives the sink the SafeDep Cloud that --report cloud sends to. The
// runner binds the sink after it checks the run, before the scan.
func (s *Sink) Bind(t Target) { s.target = &t }

// Publish sends the cloud report to SafeDep Cloud and returns the URL of the
// scan in the app.
func (s *Sink) Publish(ctx context.Context, r plugin.Report) (string, error) {
	if s.target == nil {
		return "", errors.New("vet did not open SafeDep Cloud for the cloud report")
	}
	creds := s.target.Creds
	if creds.Refused() {
		return "", errors.New("SafeDep Cloud refused the workload identity of the job, so vet sent no report")
	}
	up, err := gzipFile(ctx, func(ctx context.Context, w io.Writer) (*cloudreportv1.CloudReportHeader, error) {
		return s.write(ctx, r, w)
	})
	if err != nil {
		return "", err
	}
	defer func() {
		if err := os.Remove(up.path); err != nil {
			log.Warnf("cloud report: remove %s: %v", up.path, err)
		}
	}()
	up.project, up.version = s.opts.Project, s.opts.Version
	ep, err := grpcdial.Cloud(s.target.APIURL, creds)
	if err != nil {
		return "", err
	}
	conn, err := grpcdial.Dial("vet-cloudreport", ep)
	if err != nil {
		return "", err
	}
	defer func() {
		if err := conn.Close(); err != nil {
			log.Warnf("cloud report: close the connection: %v", err)
		}
	}()
	u := &uploader{
		client: controltowerv1grpc.NewCloudReportServiceClient(conn), http: http.DefaultClient,
		tenant: creds.TenantDomain(), wait: firstWait, maxTime: uploadTime,
	}
	url, err := u.send(ctx, up)
	if errors.Is(err, errNoAnswer) {
		return "", fmt.Errorf("%w. Send the report again with: vet report show %s --report cloud", err, up.header.GetScanId())
	}
	return url, err
}

// Write writes the cloud report as one gzip stream: the bytes that an
// upload sends.
func (s *Sink) Write(ctx context.Context, r plugin.Report, w io.Writer) error {
	_, err := s.write(ctx, r, w)
	return err
}

func (*Sink) write(ctx context.Context, r plugin.Report, w io.Writer) (*cloudreportv1.CloudReportHeader, error) {
	if r.Header().Scan.Kind == report.ScanKindEndpoint {
		return nil, ErrEndpointAudit()
	}
	zw := gzip.NewWriter(w)
	h, err := encode(ctx, r, zw)
	if err != nil {
		return nil, err
	}
	return h, zw.Close()
}

// ErrEndpointAudit is the error of a cloud report of an endpoint audit.
// SafeDep Cloud cannot place the report of an audit yet.
func ErrEndpointAudit() error {
	const msg = "the SafeDep Cloud report of an endpoint audit is not available yet"
	return usefulerror.NewUsefulError().
		WithCode(CodeEndpointAudit).
		WithHumanError(msg).
		WithHelp("Remove the cloud format from vet endpoint audit. vet scan writes a cloud report.").
		WithMsg(msg)
}

// OptionsSchema returns the JSON Schema of the options.
func (*Sink) OptionsSchema() []byte { return optschema.Of(&Options{}) }
