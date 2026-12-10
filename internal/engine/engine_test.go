package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/plugins/extractors"
	"github.com/safedep/vet/v2/internal/plugins/sources"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

const lock = `{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"left-pad": "^1.3.0"}},
    "node_modules/left-pad": {"version": "1.3.0"},
    "node_modules/evil": {"version": "1.0.0"}
  }
}`

func project(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "vendor"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vendor", "requirements.txt"), []byte("flask==3.0.0\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.31.0\n"), 0o600))
	return dir
}

// fakeEnricher sets a license on each package, and counts the packages.
type fakeEnricher struct {
	mu    sync.Mutex
	seen  int
	calls int
	err   error
	delay time.Duration
}

func (f *fakeEnricher) Enrich(ctx context.Context, pkgs []*model.Package) error {
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen += len(pkgs)
	f.calls++
	if f.err != nil {
		return f.err
	}
	for _, p := range pkgs {
		p.Insight = &model.Insight{Licenses: []string{"MIT"}}
	}
	return nil
}

// nameControl reports each package with a name.
type nameControl struct {
	name string
	err  error
}

func (c nameControl) Evaluate(_ context.Context, m *model.Manifest, _ plugin.State) ([]finding.Finding, error) {
	if c.err != nil {
		return nil, c.err
	}
	var out []finding.Finding
	for _, p := range m.Packages {
		if p.ID.RawName() == c.name {
			out = append(out, finding.ForPackage(finding.Meta{
				ControlID: "test-name", Family: finding.FamilyMalware, Severity: finding.SeverityCritical, Title: "bad name",
			}, m.Path, p, finding.Key{}))
		}
	}
	return out, nil
}

type fixture struct {
	store *state.Store
	cache *state.Cache
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	root := t.TempDir()
	s, err := state.Open(context.Background(), state.Options{StateDir: filepath.Join(root, "state")})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, s.Close()) })
	c, err := state.OpenCache(context.Background(), filepath.Join(root, "cache"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, c.Close()) })
	return &fixture{store: s, cache: c}
}

func codeExtractors(plugin.ArtifactKind) ([]plugin.Extractor, error) { return extractors.Default() }

func (f *fixture) options(t testing.TB, target string, en *fakeEnricher, controls ...Control) Options {
	t.Helper()
	src, err := sources.New(target, sources.Options{})
	require.NoError(t, err)
	o := Options{
		Store: f.store, Cache: f.cache, Source: src, Extractors: codeExtractors,
		OptionsHash: "h", VetVersion: "test", BatchSize: 2, Controls: controls,
	}
	if en != nil {
		o.Enrichers = []Enricher{{Name: "fake", Version: "1", TTL: time.Hour, Plugin: en}}
	}
	return o
}

func runScan(t *testing.T, o Options) *Result {
	t.Helper()
	res, err := Run(context.Background(), o)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, res.Scan.Close()) })
	return res
}

func TestRunFullScan(t *testing.T) {
	f := newFixture(t)
	en := &fakeEnricher{}
	o := f.options(t, project(t), en, Control{ID: "test-name", Plugin: nameControl{name: "evil"}})
	o.Exclude = []string{"vendor"}
	res := runScan(t, o)

	assert.Equal(t, state.StatusCompleted, res.Entry.Status)
	assert.Equal(t, 3, en.seen, "left-pad, evil and requests once each, and flask is excluded")
	assert.Equal(t, 1, res.Entry.Findings)
	assert.Equal(t, string(report.GateNone), res.Entry.Gate)

	tr := res.Scan.Trailer()
	require.NotNil(t, tr)
	assert.Equal(t, 1, tr.Summary.Findings)
	assert.Equal(t, 3, tr.Summary.Packages)
	assert.Equal(t, 2, tr.Summary.Manifests)

	p, err := res.Scan.Package(context.Background(), model.MustPackageVersion(model.EcosystemNpm, "left-pad", "1.3.0"))
	require.NoError(t, err)
	require.NotNil(t, p.Insight)
	assert.True(t, p.Direct)

	h := res.Scan.Header()
	require.NotNil(t, h)
	assert.Equal(t, res.Entry.ID, h.Scan.ID)
	assert.False(t, h.Scan.Continued)
}

func TestCacheAnswersTheNextScan(t *testing.T) {
	f := newFixture(t)
	dir := project(t)
	runScan(t, f.options(t, dir, &fakeEnricher{}))

	en := &fakeEnricher{}
	o := f.options(t, dir, en)
	o.Fresh = true
	res := runScan(t, o)
	assert.Zero(t, en.seen, "the cache answers each package")
	p, err := res.Scan.Package(context.Background(), model.MustPackageVersion(model.EcosystemPyPI, "requests", "2.31.0"))
	require.NoError(t, err)
	require.NotNil(t, p.Insight)
}

func TestFailOpen(t *testing.T) {
	cases := []struct {
		name      string
		enrichErr error
		control   error
		strict    bool
		wantErr   error
		wantCode  string
		wantLevel report.DiagnosticLevel
		wantMsg   string
	}{
		{name: "enricher unavailable", enrichErr: plugin.ErrUnavailable, wantCode: report.CodeEnrichUnavailable, wantLevel: report.DiagnosticWarning},
		{name: "enricher unavailable with a fix", enrichErr: plugin.UnavailableError("Set GITHUB_TOKEN."), wantCode: report.CodeEnrichUnavailable, wantLevel: report.DiagnosticWarning, wantMsg: "Set GITHUB_TOKEN."},
		{name: "enricher unavailable strict", enrichErr: plugin.ErrUnavailable, strict: true, wantErr: ErrStrict, wantCode: report.CodeEnrichUnavailable, wantLevel: report.DiagnosticWarning},
		{name: "enricher error", enrichErr: errors.New("boom"), wantCode: report.CodeEnrichFailed, wantLevel: report.DiagnosticError},
		{name: "enricher error strict", enrichErr: errors.New("boom"), strict: true, wantErr: ErrStrict, wantCode: report.CodeEnrichFailed, wantLevel: report.DiagnosticError},
		{name: "control error", control: errors.New("bad"), wantCode: report.CodeControlFailed, wantLevel: report.DiagnosticError},
		{name: "control unavailable", control: plugin.ErrUnavailable, wantCode: report.CodeControlUnavailable, wantLevel: report.DiagnosticWarning},
		{name: "control unavailable strict", control: plugin.ErrUnavailable, strict: true, wantErr: ErrStrict, wantCode: report.CodeControlUnavailable, wantLevel: report.DiagnosticWarning},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			o := f.options(t, project(t), &fakeEnricher{err: tc.enrichErr}, Control{ID: "c", Plugin: nameControl{err: tc.control}})
			o.Strict = tc.strict
			res, err := Run(context.Background(), o)
			require.NotNil(t, res)
			t.Cleanup(func() { assert.NoError(t, res.Scan.Close()) })
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, state.StatusCompleted, res.Entry.Status, "the scan completes")

			var diags []*report.Diagnostic
			for rec, err := range res.Scan.Records(context.Background()) {
				require.NoError(t, err)
				if rec.Diagnostic != nil {
					diags = append(diags, rec.Diagnostic)
				}
			}
			require.NotEmpty(t, diags)
			if tc.control == nil {
				require.Len(t, diags, 1, "one diagnostic for a repeated problem")
				assert.Greater(t, diags[0].Count, 1)
			}
			for _, d := range diags {
				assert.Equal(t, tc.wantCode, d.Code)
				assert.Equal(t, tc.wantLevel, d.Level)
				if tc.wantMsg != "" {
					assert.Equal(t, tc.wantMsg, d.Message)
				}
			}
		})
	}
}

// A diagnostic of the caller is in the report and counts for --strict.
func TestCallerDiagnostics(t *testing.T) {
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%v", strict), func(t *testing.T) {
			f := newFixture(t)
			o := f.options(t, project(t), &fakeEnricher{})
			o.Strict = strict
			o.Diagnostics = []*report.Diagnostic{{Level: report.DiagnosticWarning, Code: report.CodeBasePolicyInvalid, Component: "policy", Message: "does not load"}}
			res, err := Run(context.Background(), o)
			require.NotNil(t, res)
			t.Cleanup(func() { assert.NoError(t, res.Scan.Close()) })
			if strict {
				assert.ErrorIs(t, err, ErrStrict)
			} else {
				require.NoError(t, err)
			}
			diags := diagnosticsOf(t, res)
			require.Len(t, diags, 1)
			assert.Equal(t, report.CodeBasePolicyInvalid, diags[0].Code)
			assert.Equal(t, 1, diags[0].Count)
		})
	}
}

func TestPURLTarget(t *testing.T) {
	f := newFixture(t)
	en := &fakeEnricher{}
	res := runScan(t, f.options(t, "pkg:npm/evil@1.0.0", en, Control{ID: "test-name", Plugin: nameControl{name: "evil"}}))
	assert.Equal(t, 1, en.seen)
	assert.Equal(t, 1, res.Entry.Findings)
	assert.Equal(t, "purl:pkg:npm/evil@1.0.0", res.Entry.TargetKey)
}

func TestWalkFollowsLinksInsideTheTarget(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".vscode"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "scripts"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "scripts", "tasks.txt"), []byte(`{"tasks": []}`), 0o600))
	require.NoError(t, os.Symlink(filepath.Join("..", "scripts", "tasks.txt"), filepath.Join(dir, ".vscode", "tasks.json")))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "reqs.txt"), []byte("flask==3.0.0\n"), 0o600))
	require.NoError(t, os.Symlink(filepath.Join(outside, "reqs.txt"), filepath.Join(dir, "requirements.txt")))
	require.NoError(t, os.Symlink("scripts", filepath.Join(dir, "linked-dir")))

	f := newFixture(t)
	res := runScan(t, f.options(t, dir, nil))
	var paths []string
	for m, err := range res.Scan.Manifests(context.Background()) {
		require.NoError(t, err)
		paths = append(paths, m.Path)
	}
	assert.Equal(t, []string{".vscode/tasks.json"}, paths, "the link inside the target is read, the link outside is not")
}

func TestWalkFollowsLinkedConfigFolders(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "cfg"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cfg", "tasks.json"), []byte(`{"tasks": []}`), 0o600))
	require.NoError(t, os.Symlink("cfg", filepath.Join(dir, ".vscode")))
	require.NoError(t, os.Symlink("..", filepath.Join(dir, "cfg", ".claude")))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "pkgs", "a"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pkgs", "a", "requirements.txt"), []byte("flask==3.0.0\n"), 0o600))
	require.NoError(t, os.Symlink(filepath.Join("pkgs", "a"), filepath.Join(dir, "linked-pkg")))

	f := newFixture(t)
	res := runScan(t, f.options(t, dir, nil))
	var paths []string
	for m, err := range res.Scan.Manifests(context.Background()) {
		require.NoError(t, err)
		paths = append(paths, m.Path)
	}
	assert.ElementsMatch(t, []string{".vscode/tasks.json", "pkgs/a/requirements.txt"}, paths,
		"a linked config folder is read, a link back to the root and other linked folders are not")
}

func TestWalkReadsEachNameOfALinkedFolder(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "cfg"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cfg", "tasks.json"), []byte(`{"tasks": []}`), 0o600))
	require.NoError(t, os.Symlink("cfg", filepath.Join(dir, ".claude")))
	require.NoError(t, os.Symlink("cfg", filepath.Join(dir, ".vscode")))

	f := newFixture(t)
	res := runScan(t, f.options(t, dir, nil))
	var paths []string
	for m, err := range res.Scan.Manifests(context.Background()) {
		require.NoError(t, err)
		paths = append(paths, m.Path)
	}
	assert.Contains(t, paths, ".vscode/tasks.json", ".claude comes first and must not hide .vscode")
}

func TestWalkBoundsLinkedFolders(t *testing.T) {
	// Each folder links twice to the next one, so the names double at each
	// level: 2^12 paths with no bound.
	dir := t.TempDir()
	const levels = 12
	for i := range levels {
		cur := filepath.Join(dir, fmt.Sprintf("d%d", i))
		require.NoError(t, os.MkdirAll(cur, 0o700))
		next := fmt.Sprintf("../d%d", i+1)
		require.NoError(t, os.Symlink(next, filepath.Join(cur, ".vscode")))
		require.NoError(t, os.Symlink(next, filepath.Join(cur, ".claude")))
	}
	require.NoError(t, os.MkdirAll(filepath.Join(dir, fmt.Sprintf("d%d", levels)), 0o700))

	f := newFixture(t)
	res := runScan(t, f.options(t, dir, nil))
	var msgs []string
	for rec, err := range res.Scan.Records(context.Background()) {
		require.NoError(t, err)
		if rec.Diagnostic != nil {
			msgs = append(msgs, rec.Diagnostic.Message)
		}
	}
	assert.True(t, slices.ContainsFunc(msgs, func(m string) bool {
		return strings.Contains(m, fmt.Sprintf("at most %d linked folders", extractors.MaxLinkedDirs))
	}), "the walk stops at the bound and says so: %v", msgs)
}

// artifactSource yields one artifact.
type artifactSource struct{ a plugin.Artifact }

func (s artifactSource) Artifacts(context.Context) iter.Seq2[plugin.Artifact, error] {
	return func(yield func(plugin.Artifact, error) bool) { yield(s.a, nil) }
}

func TestSourceDiagnosticsReachTheReport(t *testing.T) {
	f := newFixture(t)
	o := f.options(t, project(t), nil)
	d := &report.Diagnostic{Level: report.DiagnosticWarning, Code: "endpoint_package_cap", Component: "endpoint", Message: "too many package files"}
	o.Source = artifactSource{plugin.Artifact{
		Kind: plugin.ArtifactEndpoint, Key: "endpoint:test", Label: "endpoint test", Diagnostics: []*report.Diagnostic{d},
	}}
	res := runScan(t, o)
	var diags []*report.Diagnostic
	for rec, err := range res.Scan.Records(context.Background()) {
		require.NoError(t, err)
		if rec.Diagnostic != nil {
			diags = append(diags, rec.Diagnostic)
		}
	}
	require.Len(t, diags, 1)
	assert.Equal(t, "endpoint_package_cap", diags[0].Code)
	assert.Equal(t, "too many package files", diags[0].Message)
	assert.Equal(t, 1, res.Scan.Trailer().Summary.Diagnostics)
}

// rootReader reports each manifest whose file, read through its Root,
// holds want.
type rootReader struct{ want string }

func (c rootReader) Evaluate(_ context.Context, m *model.Manifest, _ plugin.State) ([]finding.Finding, error) {
	data, err := fs.ReadFile(m.Root, m.Path)
	if err != nil || !strings.Contains(string(data), c.want) {
		return nil, err
	}
	return []finding.Finding{finding.ForPackage(finding.Meta{
		ControlID: "test-root", Family: finding.FamilyMalware, Severity: finding.SeverityLow, Title: "read",
	}, m.Path, m.Packages[0], finding.Key{})}, nil
}

// TestEndpointReadsThroughTheArtifactRoot reads the files of an endpoint
// through the Root of the artifact, in the extraction and in the controls.
// The endpoint source fences the files of another user there.
func TestEndpointReadsThroughTheArtifactRoot(t *testing.T) {
	f := newFixture(t)
	o := f.options(t, project(t), nil, Control{ID: "test-root", Plugin: rootReader{want: "left-pad"}})
	disk := t.TempDir()
	o.Source = artifactSource{plugin.Artifact{
		Kind: plugin.ArtifactEndpoint, Key: "endpoint:test", Label: "endpoint test", Path: disk,
		Root: fstest.MapFS{
			"proj/package.json": {Data: []byte(`{"name": "app", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}}`)},
		},
		Include: []string{"proj/package.json"},
	}}
	res := runScan(t, o)
	p, err := res.Scan.Package(context.Background(), model.MustPackageVersion(model.EcosystemNpm, "left-pad", "1.3.0"))
	require.NoError(t, err)
	require.NotNil(t, p, "the extraction reads the Root, not the folder on disk")
	assert.Equal(t, 1, res.Scan.Trailer().Summary.Findings, "the control reads the Root")
}

// cancelingRoot is the Root of an endpoint. Its Stat ends the scan and
// refuses the file.
type cancelingRoot struct {
	fstest.MapFS
	cancel context.CancelFunc
	stats  *int
}

func (c cancelingRoot) Stat(string) (fs.FileInfo, error) {
	*c.stats++
	c.cancel()
	return nil, fs.ErrPermission
}

// TestEndpointStopsWhenTheScanEnds stops the walk of the endpoint files when
// the scan ends, also when the Root refuses each file.
func TestEndpointStopsWhenTheScanEnds(t *testing.T) {
	f := newFixture(t)
	o := f.options(t, project(t), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stats := 0
	o.Source = artifactSource{plugin.Artifact{
		Kind: plugin.ArtifactEndpoint, Key: "endpoint:test", Label: "endpoint test", Path: t.TempDir(),
		Root:    cancelingRoot{MapFS: fstest.MapFS{}, cancel: cancel, stats: &stats},
		Include: []string{"a.json", "b.json", "c.json"},
	}}
	res, err := Run(ctx, o)
	if res != nil && res.Scan != nil {
		assert.NoError(t, res.Scan.Close())
	}
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, stats, "the walk reads no file after the scan ends")
}

// TestEndpointSkipsAFileThatTheRootRefuses reads the other files of an
// endpoint when its Root refuses one, as the fence of a home does for a
// link out of the home. The report gives a diagnostic for that file.
func TestEndpointSkipsAFileThatTheRootRefuses(t *testing.T) {
	f := newFixture(t)
	o := f.options(t, project(t), nil)
	o.Source = artifactSource{plugin.Artifact{
		Kind: plugin.ArtifactEndpoint, Key: "endpoint:test", Label: "endpoint test", Path: t.TempDir(),
		Root: fstest.MapFS{
			"proj/package.json": {Data: []byte(`{"name": "app", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}}`)},
		},
		Include: []string{"home/alice/.claude/settings.json", "proj/package.json"},
	}}
	res := runScan(t, o)
	p, err := res.Scan.Package(context.Background(), model.MustPackageVersion(model.EcosystemNpm, "left-pad", "1.3.0"))
	require.NoError(t, err)
	require.NotNil(t, p, "the audit reads the other files")
	var diags []*report.Diagnostic
	for rec, err := range res.Scan.Records(context.Background()) {
		require.NoError(t, err)
		if rec.Diagnostic != nil {
			diags = append(diags, rec.Diagnostic)
		}
	}
	require.Len(t, diags, 1)
	assert.Equal(t, report.CodeExtractFailed, diags[0].Code)
	assert.Contains(t, diags[0].Message, "home/alice/.claude/settings.json")
}
