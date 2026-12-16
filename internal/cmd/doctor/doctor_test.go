package doctor

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/managed"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/config"
	"github.com/safedep/vet/v2/internal/credentials"
	"github.com/safedep/vet/v2/internal/github"
	"github.com/safedep/vet/v2/internal/tui/checklist"
	"github.com/safedep/vet/v2/report"
	"github.com/safedep/vet/v2/test/acceptance/stub"
)

func TestSizeMessage(t *testing.T) {
	cases := []struct {
		name  string
		scans int
		used  int64
		limit string
		want  string
	}{
		{name: "limit", scans: 3, used: 12062720, limit: "2GB", want: "3 scans use 12.1 MB of the limit of 2GB"},
		{name: "no limit", scans: 0, used: 0, want: "0 scans use 0 B"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, sizeMessage(tc.scans, tc.used, tc.limit))
		})
	}
}

func TestStatusItem(t *testing.T) {
	for s, want := range map[Status]checklist.Status{Pass: checklist.Pass, Warn: checklist.Warn, Fail: checklist.Fail} {
		assert.Equal(t, want, s.item(), s)
	}
}

func TestGitHubTokenCheck(t *testing.T) {
	cases := []struct {
		name string
		vars map[string]string
		want Check
	}{
		{"a token", map[string]string{"GH_TOKEN": "x"}, Check{ID: "github.token", Status: Pass, Message: "GitHub token from GH_TOKEN"}},
		{"no token", nil, Check{
			ID: "github.token", Status: Warn,
			Message: "no GitHub token. vet calls the GitHub API anonymously, with 60 calls an hour",
			Fix:     "Set GITHUB_TOKEN or run gh auth login to raise the limit.",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tp := github.EnvProvider{LookupEnv: func(k string) (string, bool) { v, ok := tc.vars[k]; return v, ok }}
			assert.Equal(t, tc.want, githubTokenCheck(context.Background(), tp))
		})
	}
}

func TestSymbolData(t *testing.T) {
	now := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	fresh := &report.SymbolBundle{ID: "f2e47dc1", SignedAt: now.Add(-24 * time.Hour), Records: 1220}
	stale := &report.SymbolBundle{ID: "f2e47dc1", SignedAt: now.Add(-10 * 24 * time.Hour), Records: 1220}
	function := func(b *report.SymbolBundle, s *report.ReachSources) *report.ReachInfo {
		return &report.ReachInfo{Level: report.ReachFunction, Status: report.ReachComputed, SymbolData: true, Symbols: b, Sources: s}
	}
	cases := []struct {
		name    string
		reach   *report.ReachInfo
		status  Status
		message string
	}{
		{name: "no reach", status: Pass, message: "the last scan computed no function reach"},
		{name: "import level", reach: &report.ReachInfo{Level: report.ReachImport, Status: report.ReachComputed}, status: Pass, message: "computed no function reach"},
		{name: "no bundle", reach: function(nil, nil), status: Warn, message: "had no symbol data"},
		{name: "no Go or Rust code", reach: &report.ReachInfo{Level: report.ReachFunction, Status: report.ReachComputed}, status: Pass, message: "needs no symbol data"},
		{name: "a fresh bundle", reach: function(fresh, &report.ReachSources{Found: 2}), status: Pass, message: "found the code of 2 of 2"},
		{name: "a stale bundle", reach: function(stale, nil), status: Warn, message: "more than 7 days ago"},
		{name: "a missing source", reach: function(fresh, &report.ReachSources{Found: 1, Missing: 2}), status: Warn, message: "found the code of 1 of 3"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := symbolData(c.reach, now)
			assert.Equal(t, "reach.symbol-data", got.ID)
			assert.Equal(t, c.status, got.Status)
			assert.Contains(t, got.Message, c.message)
		})
	}
}

// TestCredentialCheckGivesTheFixOfTheError guards the fix line of a failed
// credentials check. A broken user cloud file needs a fix in that file, not
// the advice for a half credential.
func TestCredentialCheckGivesTheFixOfTheError(t *testing.T) {
	cases := []struct {
		name     string
		vars     map[string]string
		badFile  bool
		wantFix  string
		wantText string
	}{
		{name: "half credential", vars: map[string]string{"SAFEDEP_API_KEY": "sk_test"}, wantFix: credentials.HelpIncomplete, wantText: "SAFEDEP_TENANT_ID"},
		{name: "invalid user cloud file", badFile: true, wantFix: credentials.HelpUserCloudFile, wantText: "the user cloud file is not valid: "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			for k, v := range map[string]string{
				"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config"),
				"AppData": filepath.Join(home, "AppData", "Roaming"), "LocalAppData": filepath.Join(home, "AppData", "Local"),
				"SAFEDEP_API_KEY": "", "SAFEDEP_TENANT_ID": "", "SAFEDEP_PROFILE": "",
			} {
				t.Setenv(k, v)
			}
			for k, v := range tc.vars {
				t.Setenv(k, v)
			}
			if tc.badFile {
				path, err := cloud.UserCloudFilePath()
				require.NoError(t, err)
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
				require.NoError(t, os.WriteFile(path, []byte("cloud:\n  key_storage: vault\n"), 0o600))
				tc.wantText += path
			}

			cfg := &config.Config{}
			if !tc.badFile {
				// A keychain file keeps the test off the keychain of the host.
				// It would also skip the user cloud file, so the case of the
				// broken file does not set it.
				cfg.Cloud.KeychainFile = filepath.Join(t.TempDir(), "keychain.json")
			}
			cl, c := credentialCheck(cfg, credentials.LoadLink())
			assert.Nil(t, cl)
			assert.Equal(t, Fail, c.Status)
			assert.Equal(t, tc.wantFix, c.Fix)
			assert.Contains(t, c.Message, tc.wantText)
		})
	}
}

// TestCredentialCheckStopsOnAnEndpointURLThatIsNotValid guards a
// cloud.endpoint_url of the shared managed file that dry cannot read. The
// check fails and names the file and the key. vet sends nothing to the
// address of the user.
func TestCredentialCheckStopsOnAnEndpointURLThatIsNotValid(t *testing.T) {
	link := credentials.NewLink(managed.Snapshot{Mode: managed.LoadedManaged, Source: "/etc/safedep/cloud.yml", Document: managed.Document{
		Cloud: managed.Cloud{Tenant: "acme.safedep.io", EndpointURL: "https://:8443"},
	}})
	cl, c := credentialCheck(&config.Config{}, link)
	assert.Nil(t, cl)
	assert.Equal(t, Fail, c.Status)
	assert.Contains(t, c.Message, "/etc/safedep/cloud.yml: cloud.endpoint_url")
	assert.Equal(t, credentials.HelpEndpointURL, c.Fix)
}

// TestCloudChecksUseTheAddressOfTheLink guards vet doctor on a managed
// endpoint. The workload identity exchange and the probes of the package
// lookups go to the cloud.endpoint_url of the shared managed file, as in a
// scan. SAFEDEP_CLOUD_DATA_ADDR and cloud.endpoints.api apply only in the
// other modes.
func TestCloudChecksUseTheAddressOfTheLink(t *testing.T) {
	cases := []struct {
		name    string
		snap    func(managedAddr string) managed.Snapshot
		managed bool
	}{
		{"no config", func(string) managed.Snapshot { return managed.Snapshot{Mode: managed.LoadedUnconfigured} }, false},
		{"shared managed file", func(addr string) managed.Snapshot {
			return managed.Snapshot{Mode: managed.LoadedManaged, Source: "/etc/safedep/cloud.yml", Document: managed.Document{
				Cloud: managed.Cloud{Tenant: "acme.safedep.io", EndpointURL: "https://" + addr},
			}}
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			viaFile, viaUser := startStub(t), startStub(t)
			if tc.managed {
				viaFile.SetWorkloadEnv(t, "acme.safedep.io")
			} else {
				viaUser.SetWorkloadEnv(t, "acme.safedep.io")
			}
			t.Setenv("SAFEDEP_CLOUD_DATA_ADDR", viaUser.Addr())
			cfg := config.Default()
			cfg.Cloud.Endpoints.API, cfg.Cloud.Endpoints.Community = viaUser.URL(), viaUser.URL()

			checks := cloudChecks(context.Background(), &cfg, credentials.NewLink(tc.snap(viaFile.Addr())))
			require.GreaterOrEqual(t, len(checks), 2)
			assert.Equal(t, "credentials.exchange", checks[1].ID)
			assert.Equal(t, Pass, checks[1].Status, checks[1].Message)

			want, other := viaUser, viaFile
			if tc.managed {
				want, other = viaFile, viaUser
			}
			assert.Equal(t, 1, want.Calls(stub.Exchange))
			assert.Zero(t, other.Calls(stub.Exchange))
			if tc.managed {
				assert.Zero(t, viaUser.Calls(stub.Insights), "cloud.endpoints.api does not apply on a managed endpoint")
			} else {
				assert.Equal(t, 1, viaUser.Calls(stub.Insights))
			}
		})
	}
}

func startStub(t *testing.T) *stub.Server {
	t.Helper()
	s, err := stub.Start(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}
