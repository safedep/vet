package inventory_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	controltowerv1grpc "buf.build/gen/go/safedep/api/grpc/go/safedep/services/controltower/v1/controltowerv1grpc"
	controltowerv1pb "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	servicev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/controltower/v1"
	"buf.build/go/protovalidate"
	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/cloudtarget"
	"github.com/safedep/dry/cloud/endpointidentity"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/safedep/vet/v2/internal/credentials"
	"github.com/safedep/vet/v2/internal/golden"
	"github.com/safedep/vet/v2/internal/plugins/cloud/inventory"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
	"github.com/safedep/vet/v2/test/acceptance/stub"
)

type fakeClient struct {
	emitted []*servicev1.ToolEvent
	syncErr error
	// refused is the number of events that SafeDep Cloud does not accept.
	refused int
	// emitErr fails each write to the log.
	emitErr error
	synced  bool
	closed  bool
}

func (f *fakeClient) NewEvent() (*servicev1.ToolEvent, error) {
	// The real client sets the same fields.
	return servicev1.ToolEvent_builder{
		EventId: "e", ToolName: "vet", ToolVersion: "test",
		Timestamp: timestamppb.New(time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)),
	}.Build(), nil
}

func (f *fakeClient) Emit(_ context.Context, ev *servicev1.ToolEvent) error {
	if f.emitErr != nil {
		return f.emitErr
	}
	f.emitted = append(f.emitted, ev)
	return nil
}

func (f *fakeClient) Sync(context.Context) (int, error) {
	f.synced = true
	return len(f.emitted) - f.refused, f.syncErr
}

func (f *fakeClient) Close() error {
	f.closed = true
	return nil
}

func ptr[T any](v T) *T { return &v }

var alice = &report.InventoryUser{Name: "alice", UID: "501"}

// audit holds items of most types. The values are synthetic.
var audit = inventory.Audit{
	ScanID: "s-1",
	Items: []report.InventoryItem{
		{
			Kind: report.InventoryMCPServer, Type: report.InventoryTypeMCPServer, Name: "db", Client: "cursor",
			Path: "/home/alice/.cursor/mcp.json", Scope: "system", Identity: "i-db", Source: "s-cursor", User: alice,
			Enabled: ptr(true),
			MCPServer: &report.InventoryMCP{
				Transport: "stdio", Command: "node", Args: []string{"db.js", "--name", "a b"},
				EnvNames: []string{"DB_URL"}, HeaderNames: []string{"Authorization"}, AllowedTools: []string{"query"},
			},
		},
		{
			Kind: report.InventoryAITool, Type: report.InventoryTypeCodingAgent, Name: "Claude Code", Client: "claude_code",
			Version: "2.0.1", Path: "/home/alice/.claude/settings.json", Scope: "system", Identity: "i-cc", Source: "s-cc", User: alice,
			Agent: &report.InventoryAgent{PermissionMode: "default", Model: "opus", InstructionFiles: []string{"CLAUDE.md"}, APIKeyEnvName: "ANTHROPIC_API_KEY"},
		},
		{
			Kind: report.InventoryEditorPlugin, Type: report.InventoryTypeIDEExtension, Name: "ms-python.python", Client: "vscode",
			Version: "2023.20.0", Path: "/home/alice/.vscode/extensions/extensions.json", Scope: "system", Identity: "i-py", Source: "s-vs", User: alice,
			Extension: &report.InventoryExtension{IDE: "VS Code", Ecosystem: model.EcosystemVSCode, Package: "ms-python.python"},
		},
		{
			Kind: report.InventoryAITool, Type: report.InventoryTypeAIExtension, Name: "Copilot", Client: "vscode",
			Path: "/home/alice/.vscode/extensions/extensions.json", Scope: "system", Identity: "i-cp", Source: "s-vs", User: alice,
			Extension: &report.InventoryExtension{IDE: "VS Code"},
		},
		{
			Kind: report.InventoryAITool, Type: report.InventoryTypeCLITool, Name: "Gemini CLI", Client: "gemini_cli",
			Path: "/usr/local/bin/gemini", Scope: "system", Identity: "i-g", Source: "s-g", User: alice,
			Details: map[string]string{"binary.version": "0.9.0"},
		},
		{
			Kind: report.InventorySkill, Type: report.InventoryTypeSkill, Name: "review", Client: "claude_code",
			Path: "/work/app/.claude/skills/review/SKILL.md", Scope: "project", Identity: "i-r", Source: "s-r",
		},
		{Kind: report.InventoryAITool, Name: "a record of a repository scan has no type"},
	},
}

// TestEvents pins the events of an audit, and checks each one against the
// rules of the API contract, which control-tower applies too.
func TestEvents(t *testing.T) {
	c := &fakeClient{}
	require.NoError(t, inventory.New(c).Sync(context.Background(), audit))
	assert.True(t, c.synced)

	v, err := protovalidate.New()
	require.NoError(t, err)
	var got []any
	for _, ev := range c.emitted {
		require.NoError(t, v.Validate(ev), "the event obeys the API contract")
		assert.Equal(t, "s-1", ev.GetInvocationId())
		b, err := protojson.Marshal(ev)
		require.NoError(t, err)
		var m any
		require.NoError(t, json.Unmarshal(b, &m))
		got = append(got, m)
	}
	golden.AssertJSON(t, filepath.Join("testdata", "events.golden"), got)
}

func TestSyncFailure(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"refused key", status.Error(codes.Unauthenticated, "no"), "SafeDep Cloud refused the credential"},
		{"gateway answer without trailers", status.Error(codes.Internal, "server closed the stream without sending trailers"), "SafeDep Cloud refused the credential"},
		{"network", errors.New("connection refused"), "connection refused"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := inventory.New(&fakeClient{syncErr: tc.err}).Sync(context.Background(), audit)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.Contains(t, err.Error(), "next audit")
		})
	}
}

// TestSyncNotEntitled guards the message of a tenant whose plan has no
// endpoint inventory. The client dropped the events, so the message must not
// say that the next audit sends them.
func TestSyncNotEntitled(t *testing.T) {
	err := inventory.New(&fakeClient{syncErr: fmt.Errorf("sync: %w", endpointsync.ErrNotEntitled)}).Sync(context.Background(), audit)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the SafeDep plan of the tenant does not include the endpoint inventory")
	assert.NotContains(t, err.Error(), "next audit")
	assert.NotContains(t, err.Error(), "refused the credential")
}

func TestSyncReportsRefusedEvents(t *testing.T) {
	err := inventory.New(&fakeClient{refused: 2}).Sync(context.Background(), audit)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SafeDep Cloud did not confirm 2 of the 7 events")
}

// TestSyncSendsTheLogAfterAFailedWrite guards a full log: only a send
// empties it, so a failed write must not skip the send.
func TestSyncSendsTheLogAfterAFailedWrite(t *testing.T) {
	c := &fakeClient{emitErr: errors.New("log is full")}
	err := inventory.New(c).Sync(context.Background(), audit)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "could not write 7 of the 7 events")
	assert.True(t, c.synced, "vet sends the log after a failed write")
}

// TestEachTypeHasAKind fails when a new inventory type has no kind of the
// API contract, so the sync would skip its items.
func TestEachTypeHasAKind(t *testing.T) {
	v, err := protovalidate.New()
	require.NoError(t, err)
	for _, typ := range report.InventoryTypes() {
		t.Run(string(typ), func(t *testing.T) {
			c := &fakeClient{}
			a := inventory.Audit{ScanID: "s", Items: []report.InventoryItem{{Type: typ, Name: "x", Scope: "system", Identity: "i"}}}
			require.NoError(t, inventory.New(c).Sync(context.Background(), a))
			require.Len(t, c.emitted, 2, "an item event and the summary")
			item := c.emitted[0].GetVetEvent().GetItemObserved()
			assert.NotEqual(t, controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_UNSPECIFIED, item.GetKind())
			assert.NoError(t, v.Validate(c.emitted[0]), "an item with no detail data still obeys the API contract")
		})
	}
}

// TestExtensionPackageOnTheWire checks that the event of an extension holds
// its package version only when vet sends the names of its ecosystem.
func TestExtensionPackageOnTheWire(t *testing.T) {
	cases := []struct {
		name      string
		ecosystem model.Ecosystem
		pkg       string
		wantName  string
	}{
		{name: "vscode", ecosystem: model.EcosystemVSCode, pkg: "ms-python.python", wantName: "ms-python.python"},
		{name: "huggingface", ecosystem: model.EcosystemHuggingFace, pkg: "acme/private-model"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &fakeClient{}
			a := inventory.Audit{ScanID: "s", Items: []report.InventoryItem{{
				Type: report.InventoryTypeIDEExtension, Name: "x", Version: "0123456", Scope: "system", Identity: "i",
				Extension: &report.InventoryExtension{IDE: "VS Code", Ecosystem: tc.ecosystem, Package: tc.pkg},
			}}}
			require.NoError(t, inventory.New(c).Sync(context.Background(), a))
			require.Len(t, c.emitted, 2, "an item event and the summary")
			pv := c.emitted[0].GetVetEvent().GetItemObserved().GetIdeExtension().GetPackageVersion()
			if tc.wantName == "" {
				assert.Nil(t, pv, "vet keeps the package name on the machine")
				return
			}
			assert.Equal(t, tc.wantName, pv.GetPackage().GetName())
		})
	}
}

func TestDecode(t *testing.T) {
	o, err := inventory.Decode(plugin.MapConfig(map[string]any{"endpoint_id": "ci-runner-1"}))
	require.NoError(t, err)
	assert.Equal(t, "ci-runner-1", o.EndpointID)

	_, err = inventory.Decode(plugin.MapConfig(map[string]any{"wal": "x"}))
	assert.Error(t, err, "an unknown option is an error")

	var schema map[string]any
	require.NoError(t, json.Unmarshal(o.OptionsSchema(), &schema))
	assert.Contains(t, schema["properties"], "endpoint_id")
}

type endpointServer struct {
	controltowerv1grpc.UnimplementedEndpointServiceServer
	mu     sync.Mutex
	fail   bool
	events []*servicev1.ToolEvent
	// endpoints holds the endpoint identifier of each event.
	endpoints []string
	// identities holds the endpoint of each event.
	identities []*controltowerv1pb.EndpointIdentity
}

// startEndpointServer serves es on a local port and returns its API URL.
func startEndpointServer(t *testing.T, es *endpointServer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	controltowerv1grpc.RegisterEndpointServiceServer(srv, es)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Log("serve:", err)
		}
	}()
	t.Cleanup(srv.Stop)
	return "http://" + ln.Addr().String()
}

func (e *endpointServer) SyncEvents(_ context.Context, req *servicev1.SyncEventsRequest) (*servicev1.SyncEventsResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fail {
		return nil, status.Error(codes.Unavailable, "down")
	}
	ids := make([]string, 0, len(req.GetEvents()))
	for _, ev := range req.GetEvents() {
		ids = append(ids, ev.GetEventId())
		e.events = append(e.events, ev)
		e.endpoints = append(e.endpoints, req.GetEndpoint().GetIdentifier())
		e.identities = append(e.identities, req.GetEndpoint())
	}
	return servicev1.SyncEventsResponse_builder{ConfirmedEventIds: ids}.Build(), nil
}

// TestOpenSendsThroughTheRealClient runs the endpointsync client against a
// local server: the log of each tenant, its mode, and the removal of the
// log of the stub that came before the sync.
func TestOpenSendsThroughTheRealClient(t *testing.T) {
	es := &endpointServer{}
	apiURL := startEndpointServer(t, es)

	state := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(state, "inventory-sync.wal"), []byte("{}\n"), 0o600))
	cred, err := cloud.NewAPIKeyCredential("sk_test", "acme.safedep.io")
	require.NoError(t, err)

	s, err := inventory.Open(inventory.Options{EndpointID: "ci-runner-1"}, inventory.API{URL: apiURL}, &credentials.Result{Credentials: cred}, environment.New(), state, "test")
	require.NoError(t, err)
	require.NoError(t, s.Sync(context.Background(), inventory.Audit{ScanID: "s-1", Items: audit.Items[:1]}))
	// An API key run keeps the log name of an older vet, so the events
	// that wait in that log still go out.
	logPath := filepath.Join(state, inventory.LogFile(apiURL, "acme.safedep.io", ""))
	if runtime.GOOS != "windows" {
		// The endpointsync log runs in WAL mode. SQLite removes the journal
		// files on a clean close, so the check runs while the log is open.
		for _, side := range []string{"-wal", "-shm"} {
			info, err := os.Stat(logPath + side)
			require.NoError(t, err, "the journal file %s exists while the log is open", side)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the journal file %s has the mode of the log", side)
		}
	}
	require.NoError(t, s.Close())

	es.mu.Lock()
	got := append([]*servicev1.ToolEvent(nil), es.events...)
	es.mu.Unlock()
	require.Len(t, got, 2, "the item and the summary")
	assert.Equal(t, "s-1", got[0].GetInvocationId())
	assert.NoFileExists(t, filepath.Join(state, "inventory-sync.wal"))
	info, err := os.Stat(logPath)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the log holds the inventory of each user")
	}
	assert.NotEqual(t, inventory.LogFile(apiURL, "acme.safedep.io", "m"), inventory.LogFile(apiURL, "other.safedep.io", "m"),
		"each tenant has its own log")
}

// TestOpenSendsToTheAddressOfTheSharedManagedFile guards decision D23: vet
// dials the cloud.endpoint_url of the shared managed file, and not
// cloud.endpoints.api, and keeps a log for that API. An address of another
// source leaves cloud.endpoints.api in use.
func TestOpenSendsToTheAddressOfTheSharedManagedFile(t *testing.T) {
	t.Setenv("INSECURE_GRPC_CLIENT_USE_INSECURE_TRANSPORT", "true")
	cred, err := cloud.NewAPIKeyCredential("sk_test", "acme.safedep.io")
	require.NoError(t, err)
	creds := &credentials.Result{Credentials: cred}
	cases := []struct {
		name    string
		source  cloudtarget.Source
		managed bool
	}{
		{"shared managed file", cloudtarget.SourceManagedFile, true},
		{"default address", cloudtarget.SourceDefault, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			viaURL, viaAddr := &endpointServer{}, &endpointServer{}
			apiURL := startEndpointServer(t, viaURL)
			addr := strings.TrimPrefix(startEndpointServer(t, viaAddr), "http://")
			state := t.TempDir()
			api := inventory.API{URL: apiURL, Target: cloudtarget.Target{
				Tenant: "acme.safedep.io", DataPlaneAddr: addr, DataPlaneAddrSource: tc.source,
			}}
			s, err := inventory.Open(inventory.Options{EndpointID: "ci-runner-1"}, api, creds, environment.New(), state, "test")
			require.NoError(t, err)
			require.NoError(t, s.Sync(context.Background(), inventory.Audit{ScanID: "s-1", Items: audit.Items[:1]}))
			require.NoError(t, s.Close())

			want, other, logURL := viaURL, viaAddr, apiURL
			if tc.managed {
				want, other, logURL = viaAddr, viaURL, "https://"+addr
			}
			assert.Len(t, want.events, 2, "the item and the summary")
			assert.Empty(t, other.events)
			assert.FileExists(t, filepath.Join(state, inventory.LogFile(logURL, "acme.safedep.io", "")))
		})
	}
}

// TestLogNameOfOtherCredentials guards the events that an older vet left
// in its log. A run with an API key or a keychain profile must find the log
// under the same name.
func TestLogNameOfOtherCredentials(t *testing.T) {
	assert.Equal(t, "inventory-sync-fa3223bb95ce.db", inventory.LogFile("http://api.example", "acme.safedep.io", ""))
	assert.NotEqual(t, inventory.LogFile("http://api.example", "acme.safedep.io", ""),
		inventory.LogFile("http://api.example", "acme.safedep.io", endpointidentity.MachineID("gh:acme/web")))
}

// TestWaitingEventsKeepTheirEndpoint guards a shared state directory, as on
// a self-hosted runner that scans two repositories. When the endpoint id
// changes between two runs, the events that wait for the endpoint of the
// first run must not go out with the endpoint of the second. Under a
// workload credential the id follows the repository. With an API key it
// follows SAFEDEP_ENDPOINT_ID or cloud.endpoint_id of the user cloud file.
func TestWaitingEventsKeepTheirEndpoint(t *testing.T) {
	cases := []struct {
		name  string
		creds func(t *testing.T) *credentials.Result
		// setID names the endpoint of the next run.
		setID  func(t *testing.T, id string)
		first  string
		second string
		want   string
	}{
		{
			name: "a workload credential",
			creds: func(t *testing.T) *credentials.Result {
				// The stub gives the workload credentials. The sync goes to
				// the server of the test.
				exchange, err := stub.Start(t.TempDir())
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, exchange.Close()) })
				exchange.SetWorkloadEnv(t, "acme.safedep.io")
				creds, err := credentials.Resolve(credentials.Options{})
				require.NoError(t, err)
				return creds
			},
			setID:  func(t *testing.T, id string) { t.Setenv("GITHUB_REPOSITORY", id) },
			first:  "acme/a",
			second: "acme/b",
			want:   "gh:acme/b",
		},
		{
			name:   "an API key and SAFEDEP_ENDPOINT_ID",
			creds:  apiKeyResult,
			setID:  func(t *testing.T, id string) { t.Setenv(endpointsync.EndpointIDEnvVar, id) },
			first:  "runner-7",
			second: "runner-8",
			want:   "runner-8",
		},
		{
			name:   "an API key and the endpoint id of the user cloud file",
			creds:  apiKeyResult,
			setID:  func(t *testing.T, id string) { require.NoError(t, cloud.WriteUserCloudEndpointID(id)) },
			first:  "box-1",
			second: "box-2",
			want:   "box-2",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateUserConfig(t)
			es := &endpointServer{fail: true}
			apiURL := startEndpointServer(t, es)
			state := t.TempDir()
			creds := tc.creds(t)

			tc.setID(t, tc.first)
			a, err := inventory.Open(inventory.Options{}, inventory.API{URL: apiURL}, creds, environment.New(), state, "test")
			require.NoError(t, err)
			require.Error(t, a.Sync(context.Background(), inventory.Audit{ScanID: "scan-a", Items: audit.Items[:1]}))
			require.NoError(t, a.Close())

			es.mu.Lock()
			es.fail = false
			es.mu.Unlock()
			tc.setID(t, tc.second)
			b, err := inventory.Open(inventory.Options{}, inventory.API{URL: apiURL}, creds, environment.New(), state, "test")
			require.NoError(t, err)
			require.NoError(t, b.Sync(context.Background(), inventory.Audit{ScanID: "scan-b", Items: audit.Items[:1]}))
			require.NoError(t, b.Close())

			es.mu.Lock()
			defer es.mu.Unlock()
			require.NotEmpty(t, es.events)
			for i, ev := range es.events {
				assert.Equal(t, "scan-b", ev.GetInvocationId())
				assert.Equal(t, tc.want, es.endpoints[i])
			}
		})
	}
}

// isolateUserConfig points the user config folder of each OS at a temporary
// home and clears SAFEDEP_ENDPOINT_ID. dry reads cloud.endpoint_id of the
// user cloud file there, so the file and the variable of the person who runs
// the test must not name the endpoint.
func isolateUserConfig(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	for k, v := range map[string]string{
		"HOME":                        home,
		"USERPROFILE":                 home,
		"XDG_CONFIG_HOME":             filepath.Join(home, ".config"),
		"AppData":                     filepath.Join(home, "AppData", "Roaming"),
		endpointsync.EndpointIDEnvVar: "",
	} {
		t.Setenv(k, v)
	}
}

// TestOpenResolvesTheEndpointID guards one endpoint for every SafeDep tool
// on a machine. vet must take the endpoint id in the order that every
// SafeDep tool uses: the plugin option, SAFEDEP_ENDPOINT_ID,
// cloud.endpoint_id of the user cloud file, the id of a hosted CI runner or
// a Kubernetes workload, then the host name and the machine id. With another
// order, SafeDep Cloud shows one machine as two endpoints.
func TestOpenResolvesTheEndpointID(t *testing.T) {
	hostedRunner := environment.CI{Provider: environment.CIProviderGitHubActions, Hosted: true, Repository: "acme/web"}
	pod := environment.Kubernetes{Namespace: "jobs", WorkloadName: "worker"}

	cases := []struct {
		name     string
		option   string
		variable string
		stored   string
		hosts    []environment.Host
		want     string
		wantErr  string
	}{
		{name: "the variable", variable: "runner-7", want: "runner-7"},
		{name: "the option wins over the variable", option: "ci-runner-1", variable: "runner-7", want: "ci-runner-1"},
		{name: "the variable wins over the CI runner", variable: "runner-7", hosts: []environment.Host{hostedRunner}, want: "runner-7"},
		{name: "the stored id", stored: "box-1", want: "box-1"},
		{name: "the option wins over the stored id", option: "ci-runner-1", stored: "box-1", want: "ci-runner-1"},
		{name: "the variable wins over the stored id", variable: "runner-7", stored: "box-1", want: "runner-7"},
		{name: "the stored id wins over the CI runner", stored: "box-1", hosts: []environment.Host{hostedRunner}, want: "box-1"},
		{name: "a hosted CI runner", hosts: []environment.Host{hostedRunner}, want: "gh:acme/web"},
		{name: "the CI runner wins over the Pod", hosts: []environment.Host{hostedRunner, pod}, want: "gh:acme/web"},
		{name: "a Kubernetes workload", hosts: []environment.Host{pod}, want: "k8s:jobs/worker"},
		{name: "an invalid variable", variable: "runner 7", wantErr: "SAFEDEP_ENDPOINT_ID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateUserConfig(t)
			if tc.stored != "" {
				require.NoError(t, cloud.WriteUserCloudEndpointID(tc.stored))
			}
			t.Setenv(endpointsync.EndpointIDEnvVar, tc.variable)
			es := &endpointServer{}
			s, err := inventory.Open(inventory.Options{EndpointID: tc.option}, inventory.API{URL: startEndpointServer(t, es)}, apiKeyResult(t),
				environment.New(tc.hosts...), t.TempDir(), "test")
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			got := syncedEndpoints(t, s, es)
			assert.Equal(t, tc.want, got.GetIdentifier())
			assert.Equal(t, endpointidentity.MachineID(tc.want), got.GetMachineId())
		})
	}
}

func apiKeyResult(t *testing.T) *credentials.Result {
	t.Helper()
	cred, err := cloud.NewAPIKeyCredential("sk_test", "acme.safedep.io")
	require.NoError(t, err)
	return &credentials.Result{Credentials: cred}
}

// syncedEndpoints syncs one audit and returns the endpoint that the server
// got. Each event of the audit names the same endpoint.
func syncedEndpoints(t *testing.T, s *inventory.Syncer, es *endpointServer) *controltowerv1pb.EndpointIdentity {
	t.Helper()
	require.NoError(t, s.Sync(context.Background(), inventory.Audit{ScanID: "s-1", Items: audit.Items[:1]}))
	require.NoError(t, s.Close())
	es.mu.Lock()
	defer es.mu.Unlock()
	require.NotEmpty(t, es.identities)
	for _, id := range es.identities[1:] {
		assert.Equal(t, es.identities[0].GetIdentifier(), id.GetIdentifier())
	}
	return es.identities[0]
}
