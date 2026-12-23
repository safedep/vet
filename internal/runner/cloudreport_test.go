package runner

import (
	"context"
	"testing"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/managed"
	"github.com/safedep/dry/usefulerror"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/credentials"
	"github.com/safedep/vet/v2/internal/engine"
	cloudreport "github.com/safedep/vet/v2/internal/plugins/cloud/report"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// TestBindCloudReport guards the checks of --report cloud. A run that
// cannot send its report stops with exit code 2 before the scan starts.
// --report cloud=PATH writes a file and makes no check, except that an
// endpoint audit has no cloud report yet, so it stops before the audit.
func TestBindCloudReport(t *testing.T) {
	off := false
	key, err := cloud.NewAPIKeyCredential("sk_test", "acme.safedep.io")
	require.NoError(t, err)
	login := &credentials.Result{Credentials: key}
	noConfig := managed.Snapshot{Mode: managed.LoadedUnconfigured}
	cloudOff := managed.Snapshot{Mode: managed.LoadedUser, Source: "cloud.yml", Document: managed.Document{
		Cloud: managed.Cloud{Tenant: "acme.safedep.io", Enabled: &off},
	}}
	otherTenant := managed.Snapshot{Mode: managed.LoadedUser, Source: "cloud.yml", Document: managed.Document{
		Cloud: managed.Cloud{Tenant: "other.safedep.io"},
	}}
	const origin = "https://github.com/acme/app"
	cases := []struct {
		name     string
		kind     report.ScanKind
		snap     managed.Snapshot
		creds    *credentials.Result
		workload bool
		project  string
		origin   string
		file     bool
		code     string
		msg      string
	}{
		{name: "an upload", kind: report.ScanKindScan, snap: noConfig, creds: login, origin: origin},
		{name: "the project option names the project", kind: report.ScanKindScan, snap: noConfig, creds: login, project: "web"},
		{name: "a workload credential names the project", kind: report.ScanKindScan, snap: noConfig, workload: true},
		{name: "a file makes no check", kind: report.ScanKindScan, snap: cloudOff, creds: &credentials.Result{}, file: true},
		{name: "an endpoint audit", kind: report.ScanKindEndpoint, snap: noConfig, creds: login, origin: origin, code: cloudreport.CodeEndpointAudit},
		{name: "an endpoint audit to a file", kind: report.ScanKindEndpoint, snap: noConfig, creds: login, file: true, code: cloudreport.CodeEndpointAudit},
		{name: "the cloud config turns vet off", kind: report.ScanKindScan, snap: cloudOff, creds: login, origin: origin, code: CodeCloudOff, msg: "cloud.yml sets"},
		{name: "no credentials", kind: report.ScanKindScan, snap: noConfig, creds: &credentials.Result{}, origin: origin, code: CodeCloudCredentials, msg: "no SafeDep Cloud credentials"},
		{name: "no origin and no project", kind: report.ScanKindScan, snap: noConfig, creds: login, code: CodeCloudProject, msg: "cannot name the project"},
		{name: "another tenant in the cloud config", kind: report.ScanKindScan, snap: otherTenant, creds: login, origin: origin, code: CodeCloudTenant, msg: "other.safedep.io"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			creds := tc.creds
			if tc.workload {
				startStub(t).SetWorkloadEnv(t, "acme.safedep.io")
				creds, err = credentials.Resolve(credentials.Options{})
				require.NoError(t, err)
				_, ok := creds.Workload()
				require.True(t, ok)
			}
			s, err := cloudreport.New(plugin.MapConfig{"project": tc.project})
			require.NoError(t, err)
			out := engine.Output{Format: cloudreport.Name, Publish: !tc.file, Sink: s}
			if tc.file {
				out.Path = "out.pb.gz"
			}
			cl := &Cloud{Link: credentials.NewLink(tc.snap), Creds: creds, APIURL: "https://api.safedep.io"}

			err = bindCloudReport([]engine.Output{out}, cl, tc.kind, tc.origin)
			if tc.code == "" {
				require.NoError(t, err)
				return
			}
			ue, ok := usefulerror.AsUsefulError(err)
			require.True(t, ok, "%v", err)
			assert.Equal(t, tc.code, ue.Code())
			assert.Equal(t, app.ExitUsage, app.ExitCode(err))
			assert.Contains(t, err.Error(), tc.msg)
			_, err = s.(plugin.Publisher).Publish(context.Background(), nil)
			assert.ErrorContains(t, err, "did not open SafeDep Cloud", "a refused run binds no sink")
		})
	}
}
