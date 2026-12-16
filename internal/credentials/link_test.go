package credentials

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/cloudtarget"
	"github.com/safedep/dry/cloud/managed"
	"github.com/safedep/dry/toolcontract"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	managedFile = "/etc/safedep/cloud.yml"
	userFile    = "/home/alice/.config/safedep/cloud.yml"
)

func off() *bool { v := false; return &v }

// TestGate guards the three states of the cloud gate and the line that vet
// prints when the gate is off. The shared managed file cannot be put on a
// test host, so this table holds its cases.
func TestGate(t *testing.T) {
	invalid := errors.New("/etc/safedep/cloud.yml: line 3: cloud.tenant is missing")
	cases := []struct {
		name    string
		snap    managed.Snapshot
		useCase string
		state   managed.GateState
		invalid bool
		reason  string
	}{
		{
			name:    "no config",
			snap:    managed.Snapshot{Mode: managed.LoadedUnconfigured},
			useCase: toolcontract.UseCaseInventory,
			state:   managed.GateNoConfig,
		},
		{
			name: "shared managed file links vet",
			snap: managed.Snapshot{
				Mode: managed.LoadedManaged, Source: managedFile,
				Document: managed.Document{Cloud: managed.Cloud{Tenant: "acme.safedep.io"}},
			},
			useCase: toolcontract.UseCaseInventory,
			state:   managed.GateOn,
		},
		{
			name: "shared managed file turns the cloud link off",
			snap: managed.Snapshot{
				Mode: managed.LoadedManaged, Source: managedFile,
				Document: managed.Document{Cloud: managed.Cloud{Enabled: off()}},
			},
			useCase: toolcontract.UseCaseInventory,
			state:   managed.GateOff,
			reason:  "/etc/safedep/cloud.yml sets cloud.enabled: false",
		},
		{
			name: "user cloud file turns vet off",
			snap: managed.Snapshot{
				Mode: managed.LoadedUser, Source: userFile,
				Document: managed.Document{Cloud: managed.Cloud{Tenant: "acme.safedep.io"}, Tools: map[string]managed.Tool{"vet": {Cloud: off()}}},
			},
			useCase: toolcontract.UseCaseInventory,
			state:   managed.GateOff,
			reason:  userFile + " sets tools.vet.cloud: false",
		},
		{
			name: "another tool off leaves vet on",
			snap: managed.Snapshot{
				Mode: managed.LoadedUser, Source: userFile,
				Document: managed.Document{Cloud: managed.Cloud{Tenant: "acme.safedep.io"}, Tools: map[string]managed.Tool{"pmg": {Cloud: off()}}},
			},
			useCase: toolcontract.UseCaseInventory,
			state:   managed.GateOn,
		},
		{
			name: "inventory use case off",
			snap: managed.Snapshot{
				Mode: managed.LoadedManaged, Source: managedFile,
				Document: managed.Document{
					Cloud:    managed.Cloud{Tenant: "acme.safedep.io"},
					UseCases: map[string]managed.UseCase{toolcontract.UseCaseInventory: {Enabled: off()}},
				},
			},
			useCase: toolcontract.UseCaseInventory,
			state:   managed.GateOff,
			reason:  "/etc/safedep/cloud.yml sets use_cases.inventory.enabled: false",
		},
		{
			name: "inventory use case off leaves vet on",
			snap: managed.Snapshot{
				Mode: managed.LoadedManaged, Source: managedFile,
				Document: managed.Document{
					Cloud:    managed.Cloud{Tenant: "acme.safedep.io"},
					UseCases: map[string]managed.UseCase{toolcontract.UseCaseInventory: {Enabled: off()}},
				},
			},
			state: managed.GateOn,
		},
		{
			name: "use case off by default",
			snap: managed.Snapshot{
				Mode: managed.LoadedManaged, Source: managedFile,
				Document: managed.Document{Cloud: managed.Cloud{Tenant: "acme.safedep.io"}},
			},
			useCase: toolcontract.UseCaseMCP,
			state:   managed.GateOff,
			reason:  "/etc/safedep/cloud.yml does not set use_cases.mcp.enabled, and the use case is off by default",
		},
		{
			name:    "config not valid",
			snap:    managed.Snapshot{Mode: managed.LoadedInvalidConfig, Source: managedFile, Err: invalid},
			useCase: toolcontract.UseCaseInventory,
			state:   managed.GateOff,
			invalid: true,
			reason:  "the SafeDep cloud config is not valid (/etc/safedep/cloud.yml: line 3: cloud.tenant is missing)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := NewLink(tc.snap).Gate(tc.useCase)
			assert.Equal(t, tc.state, g.State)
			assert.Equal(t, tc.state == managed.GateOff, g.Off())
			assert.Equal(t, tc.invalid, g.Invalid())
			assert.Equal(t, tc.reason, g.Reason())
		})
	}
}

// TestGateOfAUserCloudFileWithNoTenant guards a key of a user cloud file
// that names no tenant. dry turns the cloud link of such a file off, and the
// gate must still read the key that the file holds.
func TestGateOfAUserCloudFileWithNoTenant(t *testing.T) {
	srcs, err := managed.Sources()
	require.NoError(t, err)
	for _, src := range srcs {
		if _, err := os.Lstat(src); !errors.Is(err, os.ErrNotExist) {
			t.Skipf("the shared managed file %s is on this host, so dry does not read the user cloud file", src)
		}
	}
	cases := []struct {
		name  string
		file  string
		state managed.GateState
		key   string
	}{
		{"no key", "cloud:\n  key_storage: file\n", managed.GateNoConfig, ""},
		{"cloud link off", "cloud:\n  enabled: false\n", managed.GateOff, "cloud.enabled"},
		{"vet off", "tools:\n  vet:\n    cloud: false\n", managed.GateOff, "tools.vet.cloud"},
		{"inventory off", "use_cases:\n  inventory:\n    enabled: false\n", managed.GateOff, "use_cases.inventory.enabled"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("AppData", filepath.Join(home, "AppData", "Roaming"))
			path, err := cloud.UserCloudFilePath()
			require.NoError(t, err)
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			require.NoError(t, os.WriteFile(path, []byte(tc.file), 0o600))

			g := LoadLink().Gate(toolcontract.UseCaseInventory)
			assert.Equal(t, tc.state, g.State)
			if tc.key != "" {
				assert.Equal(t, path+" sets "+tc.key+": false", g.Reason())
			}
		})
	}
}

// TestTarget guards decisions D10 and D23: the cloud config file wins over
// the login, a file of another tenant is a mismatch that names the file and
// both tenants, and only the shared managed file sets the API address.
func TestTarget(t *testing.T) {
	t.Setenv("SAFEDEP_CLOUD_DATA_ADDR", "user.example:443")
	cases := []struct {
		name     string
		snap     managed.Snapshot
		tenant   string
		addr     string
		source   cloudtarget.Source
		mismatch string
	}{
		{
			name:   "no config",
			snap:   managed.Snapshot{Mode: managed.LoadedUnconfigured},
			tenant: "acme.safedep.io", addr: "user.example:443", source: cloudtarget.SourceDefault,
		},
		{
			name: "user cloud file of the login tenant",
			snap: managed.Snapshot{
				Mode: managed.LoadedUser, Source: userFile,
				Document: managed.Document{Cloud: managed.Cloud{Tenant: "acme.safedep.io"}},
			},
			tenant: "acme.safedep.io", addr: "user.example:443", source: cloudtarget.SourceDefault,
		},
		{
			name: "user cloud file of another tenant",
			snap: managed.Snapshot{
				Mode: managed.LoadedUser, Source: userFile,
				Document: managed.Document{Cloud: managed.Cloud{Tenant: "other.safedep.io"}},
			},
			mismatch: userFile + " sets the tenant other.safedep.io, and the login is for the tenant acme.safedep.io",
		},
		{
			name: "shared managed file with an API",
			snap: managed.Snapshot{
				Mode: managed.LoadedManaged, Source: managedFile,
				Document: managed.Document{Cloud: managed.Cloud{Tenant: "acme.safedep.io", EndpointURL: "https://api.acme.example"}},
			},
			tenant: "acme.safedep.io", addr: "api.acme.example:443", source: cloudtarget.SourceManagedFile,
		},
		{
			name: "shared managed file ignores the variable",
			snap: managed.Snapshot{
				Mode: managed.LoadedManaged, Source: managedFile,
				Document: managed.Document{Cloud: managed.Cloud{Tenant: "acme.safedep.io"}},
			},
			tenant: "acme.safedep.io", addr: "api.safedep.io:443", source: cloudtarget.SourceDefault,
		},
		{
			name: "shared managed file of another tenant",
			snap: managed.Snapshot{
				Mode: managed.LoadedManaged, Source: managedFile,
				Document: managed.Document{Cloud: managed.Cloud{Tenant: "other.safedep.io"}},
			},
			mismatch: managedFile + " sets the tenant other.safedep.io, and the login is for the tenant acme.safedep.io",
		},
	}
	key, err := cloud.NewAPIKeyCredential("sk_test", "acme.safedep.io")
	require.NoError(t, err)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			link := NewLink(tc.snap)
			target, err := link.Target(&Result{Credentials: key})
			msg, ok := TenantMismatch(err)
			if tc.mismatch != "" {
				assert.True(t, ok)
				assert.Equal(t, tc.mismatch, msg)
				return
			}
			require.NoError(t, err)
			assert.False(t, ok)
			assert.Equal(t, tc.tenant, target.Tenant)
			assert.Equal(t, tc.addr, target.DataPlaneAddr)
			assert.Equal(t, tc.source, target.DataPlaneAddrSource)
			assert.Equal(t, tc.addr, link.ExchangeAddr(), "the exchange goes to the host of the data plane")
		})
	}
}
