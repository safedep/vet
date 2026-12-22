package runner

import (
	"fmt"
	"slices"

	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/credentials"
	"github.com/safedep/vet/v2/internal/engine"
	cloudreport "github.com/safedep/vet/v2/internal/plugins/cloud/report"
	"github.com/safedep/vet/v2/internal/tui/escape"
	"github.com/safedep/vet/v2/report"
)

// The error codes of a --report cloud that vet refuses before the scan.
// The command exits with code 2.
const (
	// CodeCloudOff: the cloud config turns vet off.
	CodeCloudOff = "usage_cloud_off"
	// CodeCloudCredentials: the run has no SafeDep Cloud credentials.
	CodeCloudCredentials = "usage_cloud_credentials"
	// CodeCloudProject: SafeDep Cloud cannot name the project of the scan.
	CodeCloudProject = "usage_cloud_project"
	// CodeCloudTenant: the cloud config names another tenant than the
	// login.
	CodeCloudTenant = "usage_cloud_tenant"
)

// cloudReport returns the sink of --report cloud, or nil. --report
// cloud=PATH writes a file and sends nothing.
func cloudReport(outs []engine.Output) *cloudreport.Sink {
	for _, o := range outs {
		if s, ok := o.Sink.(*cloudreport.Sink); ok && o.Publish {
			return s
		}
	}
	return nil
}

// refuseCloudEndpoint refuses a cloud report of an endpoint audit, a file
// or an upload, so that the audit does not run for a report that the sink
// refuses at the end. The sink refuses it too.
func refuseCloudEndpoint(outs []engine.Output, kind report.ScanKind) error {
	if kind == report.ScanKindEndpoint && slices.ContainsFunc(outs, func(o engine.Output) bool { return o.Format == cloudreport.Name }) {
		return cloudreport.ErrEndpointAudit()
	}
	return nil
}

// bindCloudReport checks that --report cloud can send the report of the
// scan, then binds the sink to SafeDep Cloud. It runs before the scan, so
// that a run that cannot send stops before it starts. origin is the origin
// of the scan in the form of git.OriginURL.
func bindCloudReport(outs []engine.Output, cl *Cloud, kind report.ScanKind, origin string) error {
	if err := refuseCloudEndpoint(outs, kind); err != nil {
		return err
	}
	s := cloudReport(outs)
	if s == nil {
		return nil
	}
	if g := cl.Link.Gate(""); g.Off() {
		return app.UsageErrorCode(CodeCloudOff,
			fmt.Sprintf("--report cloud: vet sends nothing to SafeDep Cloud, because %s", escape.Line(g.Reason())),
			"Remove --report cloud, or turn vet on in the SafeDep cloud config.")
	}
	creds := cl.Creds
	if creds.Anonymous() {
		return app.UsageErrorCode(CodeCloudCredentials, "--report cloud: vet has no SafeDep Cloud credentials",
			"Log in with safedep auth login, or save an API key with vet auth login")
	}
	// SafeDep Cloud takes the project of a workload credential from the
	// identity of the job.
	if _, workload := creds.Workload(); !workload && s.Project() == "" && origin == "" {
		return app.UsageErrorCode(CodeCloudProject,
			"--report cloud: SafeDep Cloud cannot name the project, because the target has no git origin of the form https://host/owner/repo",
			"Name the project in plugins.cloud.options.project, or in the environment variable VET_PLUGINS_CLOUD_OPTIONS_PROJECT")
	}
	if _, err := cl.Link.Target(creds); err != nil {
		if mismatch, ok := credentials.TenantMismatch(err); ok {
			return app.UsageErrorCode(CodeCloudTenant, "--report cloud: vet sends no report, because "+escape.Line(mismatch),
				"Log in to the tenant of the file.")
		}
		return err
	}
	s.Bind(cloudreport.Target{APIURL: cl.APIURL, Creds: creds})
	return nil
}
