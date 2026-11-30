package engine

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/gitbase/gitbasetest"
	"github.com/safedep/vet/v2/internal/github/actionslock/actionslocktest"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

const baseLock = `{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"left-pad": "^1.2.0", "old": "1.0.0"}},
    "node_modules/left-pad": {"version": "1.2.0"},
    "node_modules/old": {"version": "1.0.0"}
  }
}`

const headLock = `{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"left-pad": "^1.3.0", "evil": "1.0.0"}},
    "node_modules/left-pad": {"version": "1.3.0"},
    "node_modules/evil": {"version": "1.0.0"}
  }
}`

func write(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
}

// gitProject commits the base files on main and then writes the head
// files to the working tree.
func gitProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	repo, err := gogit.PlainInit(dir, false)
	require.NoError(t, err)
	write(t, dir, "package-lock.json", baseLock)
	write(t, dir, "requirements.txt", "requests==2.31.0\n")
	write(t, dir, "legacy/requirements.txt", "six==1.16.0\n")
	wt, err := repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, wt.AddGlob("."))
	_, err = wt.Commit("base", &gogit.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}})
	require.NoError(t, err)

	write(t, dir, "package-lock.json", headLock)
	write(t, dir, "tools/requirements.txt", "black==24.10.0\n")
	require.NoError(t, os.RemoveAll(filepath.Join(dir, "legacy")))
	return dir
}

func TestPullRequestMode(t *testing.T) {
	f := newFixture(t)
	en := &fakeEnricher{}
	o := f.options(t, gitProject(t), en,
		Control{ID: "evil", Plugin: nameControl{name: "evil"}},
		Control{ID: "requests", Plugin: nameControl{name: "requests"}},
	)
	o.BaseRef = "HEAD"
	res := runScan(t, o)
	ctx := context.Background()

	changes := map[string]model.Change{}
	previous := map[string]string{}
	for p, err := range res.Scan.Packages(ctx, plugin.PackageQuery{}) {
		require.NoError(t, err)
		changes[p.ID.String()] = p.Change
		previous[p.ID.String()] = p.PreviousVersion
	}
	assert.Equal(t, map[string]model.Change{
		"npm/left-pad@1.3.0":   model.ChangeUpgraded,
		"npm/evil@1.0.0":       model.ChangeAdded,
		"npm/old@1.0.0":        model.ChangeRemoved,
		"pypi/requests@2.31.0": model.ChangeUnchanged,
		"pypi/black@24.10.0":   model.ChangeAdded,
		"pypi/six@1.16.0":      model.ChangeRemoved,
	}, changes)
	assert.Equal(t, "1.2.0", previous["npm/left-pad@1.3.0"])

	kinds := map[string]model.Change{}
	for m, err := range res.Scan.Manifests(ctx) {
		require.NoError(t, err)
		kinds[m.Path] = m.Change
	}
	assert.Equal(t, map[string]model.Change{
		"package-lock.json":       model.ChangeModified,
		"requirements.txt":        model.ChangeUnchanged,
		"tools/requirements.txt":  model.ChangeAdded,
		"legacy/requirements.txt": model.ChangeRemoved,
	}, kinds)

	assert.Equal(t, 1, res.Entry.Findings, "the unchanged requests package gives no finding")
	assert.Equal(t, 3, en.seen, "only the introduced packages are enriched")
	assert.Equal(t, report.ScanModeDelta, res.Scan.Header().Scan.Mode)
}

func TestPullRequestModeNeedsGit(t *testing.T) {
	f := newFixture(t)
	o := f.options(t, project(t), nil)
	o.BaseRef = "main"
	res, err := Run(context.Background(), o)
	require.Error(t, err)
	assert.Equal(t, app.ExitUsage, app.ExitCode(err))
	assert.Nil(t, res, "a usage error is not a scan")
	es, err := o.Store.Index().List(context.Background(), state.ListOptions{})
	require.NoError(t, err)
	assert.Empty(t, es, "the index keeps no failed row for a usage error")
}

func TestDiff(t *testing.T) {
	id := func(name, v string) model.PackageVersion {
		return model.MustPackageVersion(model.EcosystemNpm, name, v)
	}
	head := &model.Manifest{Packages: []*model.Package{{ID: id("a", "1.0.0")}, {ID: id("b", "1.0.0")}}}
	base := &model.Manifest{Packages: []*model.Package{{ID: id("a", "1.0.0")}, {ID: id("b", "2.0.0")}}}
	diff(head, base, false)
	assert.Equal(t, model.ChangeUnchanged, head.Packages[0].Change)
	assert.Equal(t, model.ChangeDowngraded, head.Packages[1].Change)
	assert.Equal(t, model.ChangeModified, head.Change)

	same := &model.Manifest{Packages: []*model.Package{{ID: id("a", "1.0.0")}}}
	diff(same, &model.Manifest{Packages: []*model.Package{{ID: id("a", "1.0.0")}}}, true)
	assert.Equal(t, model.ChangeModified, same.Change, "a changed file is modified")

	diff(same, &model.Manifest{Packages: []*model.Package{{ID: id("a", "1.0.0")}}}, false)
	assert.Equal(t, model.ChangeUnchanged, same.Change)
}

func TestDiffRemovesOneOfTwoVersions(t *testing.T) {
	id := func(name, v string) model.PackageVersion {
		return model.MustPackageVersion(model.EcosystemNpm, name, v)
	}
	changes := func(m *model.Manifest) map[string]model.Change {
		out := map[string]model.Change{}
		for _, p := range m.Packages {
			out[p.ID.String()] = p.Change
		}
		return out
	}

	head := &model.Manifest{Packages: []*model.Package{{ID: id("foo", "2.0.0")}}}
	diff(head, &model.Manifest{Packages: []*model.Package{{ID: id("foo", "1.0.0")}, {ID: id("foo", "2.0.0")}}}, false)
	assert.Equal(t, map[string]model.Change{
		"npm/foo@2.0.0": model.ChangeUnchanged,
		"npm/foo@1.0.0": model.ChangeRemoved,
	}, changes(head))
	assert.Equal(t, model.ChangeModified, head.Change)

	upgraded := &model.Manifest{Packages: []*model.Package{{ID: id("foo", "3.0.0")}, {ID: id("foo", "2.0.0")}}}
	diff(upgraded, &model.Manifest{Packages: []*model.Package{{ID: id("foo", "1.0.0")}, {ID: id("foo", "2.0.0")}}}, false)
	assert.Equal(t, map[string]model.Change{
		"npm/foo@3.0.0": model.ChangeUpgraded,
		"npm/foo@2.0.0": model.ChangeUnchanged,
	}, changes(upgraded), "the version that an upgrade replaces is not also removed")
}

func TestPullRequestIntegrityAndPrior(t *testing.T) {
	lockOf := func(leftPad, msHash string) string {
		return `{"name": "app", "lockfileVersion": 3, "packages": {
  "": {"name": "app", "dependencies": {"left-pad": "^1.2.0", "ms": "2.1.3"}},
  "node_modules/left-pad": {"version": "` + leftPad + `", "integrity": "sha512-lp` + leftPad + `"},
  "node_modules/ms": {"version": "2.1.3", "integrity": "` + msHash + `"}
}}`
	}
	dir := t.TempDir()
	repo, err := gogit.PlainInit(dir, false)
	require.NoError(t, err)
	write(t, dir, "package.json", `{"name": "app", "dependencies": {"left-pad": "^1.2.0", "ms": "2.1.3"}}`)
	write(t, dir, "package-lock.json", lockOf("1.2.0", "sha512-old"))
	wt, err := repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, wt.AddGlob("."))
	_, err = wt.Commit("base", &gogit.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}})
	require.NoError(t, err)
	write(t, dir, "package-lock.json", lockOf("1.3.0", "sha512-new"))

	f := newFixture(t)
	en := &fakeEnricher{}
	o := f.options(t, dir, en)
	o.Enrichers[0].Prior = true
	o.BaseRef = "HEAD"
	res := runScan(t, o)
	ctx := context.Background()

	var lockID string
	for m, err := range res.Scan.Manifests(ctx) {
		require.NoError(t, err)
		if m.Path == "package-lock.json" {
			lockID = m.ID
			assert.True(t, m.LockfileOnly, "package.json did not change")
		}
	}
	require.NotEmpty(t, lockID)
	m, err := res.Scan.Manifest(ctx, lockID)
	require.NoError(t, err)
	byName := map[string]*model.Package{}
	for _, p := range m.Packages {
		byName[p.ID.RawName()] = p
	}
	assert.Equal(t, model.ChangeModified, byName["ms"].Change, "the same version with another hash")
	assert.Equal(t, "sha512-new", byName["ms"].Integrity)
	require.Equal(t, model.ChangeUpgraded, byName["left-pad"].Change)
	require.NotNil(t, byName["left-pad"].PreviousInsight, "the previous version gets its data")
	assert.Equal(t, []string{"MIT"}, byName["left-pad"].PreviousInsight.Licenses)
	assert.Equal(t, 3, en.seen, "left-pad, ms and the previous left-pad")
}

func changesOf(t *testing.T, res *Result) map[string]model.Change {
	t.Helper()
	out := map[string]model.Change{}
	for p, err := range res.Scan.Packages(context.Background(), plugin.PackageQuery{}) {
		require.NoError(t, err)
		out[p.ID.String()] = p.Change
	}
	return out
}

func TestPullRequestModeReusesBase(t *testing.T) {
	f := newFixture(t)
	dir := gitProject(t)
	o := f.options(t, dir, &fakeEnricher{})
	o.BaseRef = "HEAD"
	first := changesOf(t, runScan(t, o))

	bases, err := filepath.Glob(filepath.Join(f.store.StateDir(), baseDir, "*.json"))
	require.NoError(t, err)
	require.Len(t, bases, 1)

	second := changesOf(t, runScan(t, o))
	assert.Equal(t, first, second, "the kept base gives the same changes")

	require.NoError(t, os.WriteFile(bases[0], fmt.Appendf(nil, `{"version": %d, "manifests": [], "hashes": {}}`, baseFileVersion), 0o600))
	third := changesOf(t, runScan(t, o))
	for id, c := range third {
		assert.Equal(t, model.ChangeAdded, c, "%s: vet reads the kept base and does not extract again", id)
	}

	require.NoError(t, os.WriteFile(bases[0], []byte(`{"manifests": [], "hashes": {}}`), 0o600))
	assert.Equal(t, first, changesOf(t, runScan(t, o)), "a kept file of another version is extracted again")
}

func TestDiffMarksAChangedSourceModified(t *testing.T) {
	id := model.MustPackageVersion(model.EcosystemNpm, "ms", "2.1.3")
	npm := "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz"
	evil := "https://evil.example/ms-2.1.3.tgz"
	cases := []struct {
		name       string
		base, head model.Package
		want       model.Change
	}{
		{"same entry", model.Package{Resolved: npm, Integrity: "sha512-a"}, model.Package{Resolved: npm, Integrity: "sha512-a"}, model.ChangeUnchanged},
		{"new URL", model.Package{Resolved: npm, Integrity: "sha512-a"}, model.Package{Resolved: evil, Integrity: "sha512-a"}, model.ChangeModified},
		{"new hash", model.Package{Integrity: "sha512-a"}, model.Package{Integrity: "sha512-b"}, model.ChangeModified},
		{"hash removed", model.Package{Resolved: npm, Integrity: "sha512-a"}, model.Package{Resolved: npm}, model.ChangeModified},
		{"hash added", model.Package{Resolved: npm}, model.Package{Resolved: npm, Integrity: "sha512-a"}, model.ChangeUnchanged},
		{"now local", model.Package{}, model.Package{Local: true}, model.ChangeModified},
		{"dev turns into runtime", model.Package{Resolved: npm, Dev: true}, model.Package{Resolved: npm}, model.ChangeModified},
		{"transitive turns direct", model.Package{Resolved: npm}, model.Package{Resolved: npm, Direct: true}, model.ChangeModified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.base.ID, tc.head.ID = id, id
			head := &model.Manifest{Packages: []*model.Package{&tc.head}}
			diff(head, &model.Manifest{Packages: []*model.Package{&tc.base}}, true)
			assert.Equal(t, tc.want, tc.head.Change)
			assert.True(t, tc.head.Change.Introduces() == (tc.want == model.ChangeModified), "a modified entry gets the package findings in pull request mode")
			if tc.want == model.ChangeModified && sourceChanged(&tc.base, &tc.head) {
				assert.Equal(t, tc.base.Resolved, tc.head.PreviousResolved)
				assert.Equal(t, tc.base.Integrity, tc.head.PreviousIntegrity)
			}
		})
	}
}

func TestPreviousVersion(t *testing.T) {
	cases := []struct {
		name    string
		version string
		base    []string
		kept    []string
		want    string
	}{
		{"one base version", "2.0.0", []string{"1.0.0"}, nil, "1.0.0"},
		{"the closest below", "2.1.0", []string{"1.0.0", "2.0.0"}, []string{"1.0.0"}, "2.0.0"},
		{"base order does not matter", "2.1.0", []string{"2.0.0", "1.0.0"}, []string{"1.0.0"}, "2.0.0"},
		{"a downgrade takes the lowest above", "1.5.0", []string{"3.0.0", "2.0.0"}, nil, "2.0.0"},
		{"a kept version replaces nothing", "3.0.0", []string{"1.0.0", "2.0.0"}, []string{"1.0.0", "2.0.0"}, ""},
	}
	pv := func(v string) model.PackageVersion { return model.MustPackageVersion(model.EcosystemNpm, "x", v) }
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inHead := map[model.PackageKey]bool{pv(tc.version).Key(): true}
			for _, v := range tc.kept {
				inHead[pv(v).Key()] = true
			}
			var base []model.PackageVersion
			for _, v := range tc.base {
				base = append(base, pv(v))
			}
			got, ok := previousVersion(pv(tc.version), base, inHead)
			assert.Equal(t, tc.want != "", ok)
			if ok {
				assert.Equal(t, tc.want, got.RawVersion())
			}
		})
	}
}

// unreadableBaseProject commits a package-lock.json that does not parse, and
// writes a valid one to the working tree.
func unreadableBaseProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	repo, err := gogit.PlainInit(dir, false)
	require.NoError(t, err)
	write(t, dir, "package-lock.json", `{"lockfileVersion": 3, "packages": {`)
	wt, err := repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, wt.AddGlob("."))
	_, err = wt.Commit("base", &gogit.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}})
	require.NoError(t, err)
	write(t, dir, "package-lock.json", `{"name": "app", "lockfileVersion": 3, "packages": {
  "": {"name": "app", "dependencies": {"ms": "2.1.3"}},
  "node_modules/ms": {"version": "2.1.3", "integrity": "sha512-a"}
}}`)
	return dir
}

func TestPullRequestModeReportsABaseThatVetCannotRead(t *testing.T) {
	f := newFixture(t)
	o := f.options(t, unreadableBaseProject(t), &fakeEnricher{})
	o.BaseRef = "HEAD"
	res := runScan(t, o)

	var base *report.Diagnostic
	for _, d := range diagnosticsOf(t, res) {
		if d.Code == report.CodeDeltaFailed {
			base = d
		}
	}
	require.NotNil(t, base)
	assert.Contains(t, base.Message, "read the base of package-lock.json")
	for id, c := range changesOf(t, res) {
		assert.Equal(t, model.ChangeAdded, c, "%s: a base that vet cannot read is empty", id)
	}
	bases, err := filepath.Glob(filepath.Join(f.store.StateDir(), baseDir, "*.json"))
	require.NoError(t, err)
	assert.Empty(t, bases, "vet does not keep a base with an error")
}

// TestDiffOrdersUnderTheEcosystemRule pairs versions by the canonical name
// and orders them with the rule of the ecosystem.
func TestDiffOrdersUnderTheEcosystemRule(t *testing.T) {
	cases := []struct {
		name       string
		eco        model.Ecosystem
		pkg        string
		base, head string
		headName   string
		want       model.Change
	}{
		{"one PyPI version in two spellings", model.EcosystemPyPI, "requests", "2.31", "2.31.0", "", model.ChangeUnchanged},
		{"a PyPI release after its candidate", model.EcosystemPyPI, "pkg", "1.0rc1", "1.0", "", model.ChangeUpgraded},
		{"a PyPI candidate after its release", model.EcosystemPyPI, "pkg", "1.0", "1.0rc1", "", model.ChangeDowngraded},
		{"a renamed PyPI spelling", model.EcosystemPyPI, "Zope.Interface", "5.0", "5.1", "zope-interface", model.ChangeUpgraded},
		{"npm downgrade", model.EcosystemNpm, "a", "2.0.0", "1.0.0", "", model.ChangeDowngraded},
		{"a ref of an action has no order", model.EcosystemGitHubActions, "actions/checkout", "v4", "v3", "", model.ChangeUpgraded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headName := cmp.Or(tc.headName, tc.pkg)
			head := &model.Manifest{Packages: []*model.Package{{ID: model.MustPackageVersion(tc.eco, headName, tc.head)}}}
			base := &model.Manifest{Packages: []*model.Package{{ID: model.MustPackageVersion(tc.eco, tc.pkg, tc.base)}}}
			diff(head, base, false)
			require.Len(t, head.Packages, 1, "no base version is removed")
			assert.Equal(t, tc.want, head.Packages[0].Change)
		})
	}
}

// A file that vet cannot read, and that the change keeps as it is, gets
// A parse error carries the change of its file, so a reader of a pull
// request report can tell a file of the change from one that it keeps.
func TestPullRequestModeMarksAParseErrorWithTheFileChange(t *testing.T) {
	const broken, valid = `{"lockfileVersion": 3, "packages": {`, `{"lockfileVersion": 3, "packages": {}}`
	cases := []struct {
		name       string
		base, head map[string]string
		want       model.Change
	}{
		{"a file that the change keeps", map[string]string{"package-lock.json": broken}, map[string]string{"package-lock.json": broken}, model.ChangeUnchanged},
		{"a file that the change breaks", map[string]string{"package-lock.json": valid}, map[string]string{"package-lock.json": broken}, model.ChangeModified},
		{"a file that the change adds", map[string]string{"README.md": "x"}, map[string]string{"package-lock.json": broken}, model.ChangeAdded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			repo, err := gogit.PlainInit(dir, false)
			require.NoError(t, err)
			for rel, content := range tc.base {
				write(t, dir, rel, content)
			}
			wt, err := repo.Worktree()
			require.NoError(t, err)
			require.NoError(t, wt.AddGlob("."))
			_, err = wt.Commit("base", &gogit.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}})
			require.NoError(t, err)
			for rel, content := range tc.head {
				write(t, dir, rel, content)
			}

			f := newFixture(t)
			o := f.options(t, dir, &fakeEnricher{})
			o.BaseRef = "HEAD"
			diags := diagnosticsOf(t, runScan(t, o))

			require.Len(t, diags, 1, "one diagnostic, from the head")
			assert.Equal(t, report.CodeExtractFailed, diags[0].Code)
			assert.Equal(t, tc.want, diags[0].Change)
		})
	}
}

func diagnosticsOf(t *testing.T, res *Result) []*report.Diagnostic {
	t.Helper()
	var diags []*report.Diagnostic
	for rec, err := range res.Scan.Records(context.Background()) {
		require.NoError(t, err)
		if rec.Diagnostic != nil {
			diags = append(diags, rec.Diagnostic)
		}
	}
	return diags
}

// fileControl reads the file of each manifest, as the workflow control does.
type fileControl struct{}

func (fileControl) Evaluate(_ context.Context, m *model.Manifest, _ plugin.State) ([]finding.Finding, error) {
	if _, err := m.ReadFile(); err != nil {
		return nil, err
	}
	return nil, nil
}

// baseControl records the base version of the file of each manifest.
type baseControl struct{ seen map[string]string }

func (c baseControl) Evaluate(_ context.Context, m *model.Manifest, _ plugin.State) ([]finding.Finding, error) {
	if m.Base == nil {
		c.seen[m.Path] = "<no base>"
		return nil, nil
	}
	data, err := fs.ReadFile(m.Base, m.Path)
	if errors.Is(err, fs.ErrNotExist) {
		c.seen[m.Path] = "<not in base>"
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.seen[m.Path] = string(data)
	return nil, nil
}

func TestPullRequestModeGivesTheControlsTheBaseCommit(t *testing.T) {
	cases := []struct {
		name, baseRef string
		want          map[string]string
	}{
		{"pull request mode", "HEAD", map[string]string{"package-lock.json": baseLock, "requirements.txt": "requests==2.31.0\n", "tools/requirements.txt": "<not in base>"}},
		{"a full scan", "", map[string]string{"package-lock.json": "<no base>", "requirements.txt": "<no base>", "tools/requirements.txt": "<no base>"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			c := baseControl{seen: map[string]string{}}
			o := f.options(t, gitProject(t), &fakeEnricher{}, Control{ID: "base", Plugin: c})
			o.BaseRef = tc.baseRef
			runScan(t, o)
			for p, want := range tc.want {
				assert.Equal(t, want, c.seen[p], p)
			}
		})
	}
}

// otherFileControl reports a finding on each of its paths, for each
// manifest.
type otherFileControl struct{ paths []string }

func (c otherFileControl) Evaluate(_ context.Context, m *model.Manifest, _ plugin.State) ([]finding.Finding, error) {
	var out []finding.Finding
	for _, p := range c.paths {
		out = append(out, finding.ForFile(finding.Meta{
			ControlID: "other-file", Family: finding.FamilyHiddenCode, Severity: finding.SeverityHigh, Title: "a loader in a routed file",
		}, finding.Locus{Path: p, StartLine: 1, EndLine: 1}, finding.Key{Discriminator: m.ID}))
	}
	return out, nil
}

func TestAScanReportsNothingOnARoutedFileThatTheWalkSkips(t *testing.T) {
	f := newFixture(t)
	o := f.options(t, project(t), &fakeEnricher{}, Control{ID: "other-file", Plugin: otherFileControl{paths: []string{"vendor/setup.js", "node_modules/x/index.js", "tools/setup.js"}}})
	o.Exclude = []string{"vendor"}
	res := runScan(t, o)
	paths := map[string]bool{}
	for rec, err := range res.Scan.Records(context.Background()) {
		require.NoError(t, err)
		if rec.Finding != nil {
			paths[rec.Finding.Locus.Path] = true
		}
	}
	assert.Equal(t, map[string]bool{"tools/setup.js": true}, paths)
}

func TestIntroducedKeepsAFindingOnAnotherFile(t *testing.T) {
	head := fstest.MapFS{"jest.config.js": {Data: []byte("require('./api')")}, "api.js": {Data: []byte("eval(x)")}}
	onFile := func(p string, change model.Change) finding.Finding {
		f := finding.ForFile(finding.Meta{ControlID: "c"}, finding.Locus{Path: p}, finding.Key{})
		f.Change = change
		return f
	}
	cases := []struct {
		name     string
		manifest model.Change
		base     fstest.MapFS
		path     string
		finding  model.Change
		want     bool
	}{
		{"the control marks a sign in another file that the change keeps", model.ChangeUnchanged, head, "api.js", model.ChangeAdded, true},
		{"the change edits another file", model.ChangeUnchanged, fstest.MapFS{"jest.config.js": head["jest.config.js"], "api.js": {Data: []byte("1")}}, "api.js", "", true},
		{"the change adds another file", model.ChangeUnchanged, fstest.MapFS{"jest.config.js": head["jest.config.js"]}, "api.js", "", true},
		{"the change keeps another file", model.ChangeUnchanged, head, "api.js", "", false},
		{"the change keeps the file of the manifest", model.ChangeUnchanged, fstest.MapFS{}, "jest.config.js", "", false},
		{"the change edits the manifest", model.ChangeModified, head, "api.js", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &model.Manifest{Path: "jest.config.js", Change: tc.manifest, Root: head, Base: tc.base}
			assert.Equal(t, tc.want, introduced(onFile(tc.path, tc.finding), m))
		})
	}
}

func TestPullRequestModeSkipsTheControlsOfARemovedManifest(t *testing.T) {
	f := newFixture(t)
	o := f.options(t, gitProject(t), &fakeEnricher{}, Control{ID: "file", Plugin: fileControl{}})
	o.BaseRef = "HEAD"
	res := runScan(t, o)

	assert.Equal(t, model.ChangeRemoved, changesOf(t, res)["pypi/six@1.16.0"])
	for _, d := range diagnosticsOf(t, res) {
		assert.NotEqual(t, report.CodeControlFailed, d.Code, d.Message)
	}
}

// TestPullRequestModeReadsALinkAsTheScanDoes checks that an unchanged link
// is unchanged both when git checks it out as a link and when git checks it
// out as a file that holds the link text, as with core.symlinks=false.
func TestPullRequestModeReadsALinkAsTheScanDoes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symbolic links")
	}
	for name, checkout := range map[string]func(t *testing.T, dir string){
		"a link": func(*testing.T, string) {},
		"a file with the link text": func(t *testing.T, dir string) {
			link := filepath.Join(dir, "requirements.txt")
			require.NoError(t, os.Remove(link))
			write(t, dir, "requirements.txt", "pinned/requirements.txt")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			dir := t.TempDir()
			repo, err := gogit.PlainInit(dir, false)
			require.NoError(t, err)
			write(t, dir, "pinned/requirements.txt", "requests==2.31.0\n")
			require.NoError(t, os.Symlink("pinned/requirements.txt", filepath.Join(dir, "requirements.txt")))
			wt, err := repo.Worktree()
			require.NoError(t, err)
			require.NoError(t, wt.AddGlob("."))
			_, err = wt.Commit("base", &gogit.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}})
			require.NoError(t, err)
			checkout(t, dir)

			o := f.options(t, dir, &fakeEnricher{})
			o.BaseRef = "HEAD"
			res := runScan(t, o)
			for m, err := range res.Scan.Manifests(context.Background()) {
				require.NoError(t, err)
				assert.Equal(t, model.ChangeUnchanged, m.Change, m.Path)
			}
			for id, c := range changesOf(t, res) {
				assert.Equal(t, model.ChangeUnchanged, c, id)
			}
		})
	}
}

// TestPullRequestModeCountsAnUnresolvedBaseLinkAsChanged checks that a base
// link with no target is changed, also when the head adds a target that
// holds the bytes of the link text.
func TestPullRequestModeCountsAnUnresolvedBaseLinkAsChanged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symbolic links")
	}
	f := newFixture(t)
	dir := t.TempDir()
	repo, err := gogit.PlainInit(dir, false)
	require.NoError(t, err)
	require.NoError(t, os.Symlink("AGENTS.md", filepath.Join(dir, "CLAUDE.md")))
	wt, err := repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, wt.AddGlob("."))
	_, err = wt.Commit("base", &gogit.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}})
	require.NoError(t, err)
	write(t, dir, "AGENTS.md", "AGENTS.md")

	o := f.options(t, dir, &fakeEnricher{})
	o.BaseRef = "HEAD"
	res := runScan(t, o)
	kinds := map[string]model.Change{}
	for m, err := range res.Scan.Manifests(context.Background()) {
		require.NoError(t, err)
		kinds[m.Path] = m.Change
	}
	assert.Equal(t, map[string]model.Change{"AGENTS.md": model.ChangeAdded, "CLAUDE.md": model.ChangeModified}, kinds)
}

// TestPullRequestModeKeepsABaseForOneLinkMode checks that a kept base is
// not used for a checkout that writes a link in another form. The base of
// a link holds its target for a head link, and its link text for a head
// file.
func TestPullRequestModeKeepsABaseForOneLinkMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symbolic links")
	}
	f := newFixture(t)
	dir := t.TempDir()
	repo, err := gogit.PlainInit(dir, false)
	require.NoError(t, err)
	write(t, dir, "AGENTS.md", "# Rules\n")
	link := filepath.Join(dir, "CLAUDE.md")
	require.NoError(t, os.Symlink("AGENTS.md", link))
	wt, err := repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, wt.AddGlob("."))
	_, err = wt.Commit("base", &gogit.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}})
	require.NoError(t, err)

	o := f.options(t, dir, &fakeEnricher{})
	o.BaseRef = "HEAD"
	scan := func(form string) {
		t.Helper()
		kinds := map[string]model.Change{}
		for m, err := range runScan(t, o).Scan.Manifests(context.Background()) {
			require.NoError(t, err)
			kinds[m.Path] = m.Change
		}
		assert.Equal(t, map[string]model.Change{"AGENTS.md": model.ChangeUnchanged, "CLAUDE.md": model.ChangeUnchanged}, kinds, form)
	}
	scan("a link")
	require.NoError(t, os.Remove(link))
	write(t, dir, "CLAUDE.md", "AGENTS.md")
	scan("a file with the link text")
	require.NoError(t, os.Remove(link))
	require.NoError(t, os.Symlink("AGENTS.md", link))
	scan("a link again")
}

// A whole-scan enricher reads the unchanged packages of a pull request
// scan too. The reach of a changed package depends on their imports.
func TestPullRequestModeGivesAWholeEnricherEveryPackage(t *testing.T) {
	f := newFixture(t)
	network, code := &fakeEnricher{}, &fakeEnricher{}
	o := f.options(t, gitProject(t), network)
	o.Enrichers = append(o.Enrichers, Enricher{Name: "code", Version: "1", Plugin: code, Local: true, Whole: true})
	o.BaseRef = "HEAD"
	runScan(t, o)
	assert.Equal(t, 3, network.seen, "a batch enricher reads only the introduced packages")
	assert.Equal(t, 6, code.seen, "the whole enricher also reads the unchanged and the removed packages")
}

const (
	lockedWorkflow = ".github/workflows/ci.yml"
	actionsLock    = ".github/workflows/actions.lock"
)

// lockProject commits a workflow and the base lockfile, and then writes the
// head lockfile. An empty lockfile text means no lockfile. exec commits the
// base lockfile with the executable mode.
func lockProject(t *testing.T, base, head string, exec bool) string {
	t.Helper()
	dir := t.TempDir()
	repo, err := gogit.PlainInit(dir, false)
	require.NoError(t, err)
	write(t, dir, lockedWorkflow, "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: acme/build@v1\n      - uses: acme/test@v1\n")
	if base != "" {
		write(t, dir, actionsLock, base)
		if exec {
			require.NoError(t, os.Chmod(filepath.Join(dir, filepath.FromSlash(actionsLock)), 0o700))
		}
	}
	wt, err := repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, wt.AddGlob("."))
	_, err = wt.Commit("base", &gogit.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}})
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(filepath.Join(dir, filepath.FromSlash(actionsLock))))
	if head != "" {
		write(t, dir, actionsLock, head)
	}
	return dir
}

func workflowChange(t *testing.T, res *Result) model.Change {
	t.Helper()
	for m, err := range res.Scan.Manifests(context.Background()) {
		require.NoError(t, err)
		if m.Path == lockedWorkflow {
			return m.Change
		}
	}
	t.Fatalf("no manifest %s", lockedWorkflow)
	return ""
}

func TestPullRequestModeReportsAWorkflowThatTheActionsLockNoLongerLocks(t *testing.T) {
	keys := []string{"acme/build@v1", "acme/test@v1"}
	locked := actionslocktest.Lock{Workflows: map[string][]string{lockedWorkflow: keys}}
	moved := actionslocktest.Lock{Workflows: locked.Workflows, Commits: map[string]string{"acme/build@v1": "2222222222222222222222222222222222222222"}}
	cases := []struct {
		name  string
		base  string
		head  string
		trust bool
		exec  bool
		want  model.Change
	}{
		{name: "lockfile kept", base: locked.String(), head: locked.String(), trust: true, want: model.ChangeUnchanged},
		{name: "lockfile removed", base: locked.String(), trust: true, want: model.ChangeModified},
		{name: "executable lockfile removed", base: locked.String(), trust: true, exec: true, want: model.ChangeModified},
		{name: "entry removed", base: locked.String(), head: actionslocktest.Lock{Workflows: map[string][]string{lockedWorkflow: keys[1:]}}.String(), trust: true, want: model.ChangeModified},
		{name: "workflow removed from the lockfile", base: locked.String(), head: actionslocktest.Lock{Workflows: map[string][]string{".github/workflows/other.yml": keys}}.String(), trust: true, want: model.ChangeModified},
		{name: "commit moved", base: locked.String(), head: moved.String(), trust: true, want: model.ChangeUnchanged},
		{name: "lockfile that vet cannot read", base: locked.String(), head: locked.String() + "extra: true\n", trust: true, want: model.ChangeModified},
		{name: "lockfile added", head: locked.String(), trust: true, want: model.ChangeUnchanged},
		{name: "lockfile not trusted", base: locked.String(), trust: false, want: model.ChangeUnchanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			o := f.options(t, lockProject(t, tc.base, tc.head, tc.exec), &fakeEnricher{})
			o.BaseRef = "HEAD"
			o.TrustActionsLock = tc.trust
			for run := range 2 {
				assert.Equal(t, tc.want, workflowChange(t, runScan(t, o)), "run %d; the second run reads the kept base", run+1)
			}
		})
	}
}

func TestPullRequestModeContinuesWithTheHeadActionsLock(t *testing.T) {
	locked := actionslocktest.Lock{Workflows: map[string][]string{lockedWorkflow: {"acme/build@v1", "acme/test@v1"}}}.String()
	dir := lockProject(t, locked, locked, false)
	f := newFixture(t)
	o := f.options(t, dir, &fakeEnricher{})
	o.BaseRef = "HEAD"
	o.TrustActionsLock = true

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	stopped := o
	// The walk visits actions.lock and then ci.yml, so the stop after two
	// files comes after vet keeps the workflow.
	stopped.Observer = stopAfter{stage: StageExtract, done: 2, cancel: cancel}
	res, err := Run(ctx, stopped)
	require.ErrorIs(t, err, app.ErrInterrupted)
	require.NoError(t, res.Scan.Close())

	require.NoError(t, os.Remove(filepath.Join(dir, filepath.FromSlash(actionsLock))))
	res = runScan(t, o)
	assert.True(t, res.Continued)
	assert.Equal(t, model.ChangeModified, workflowChange(t, res), "the kept change of the workflow does not hide the removed lockfile")
}

// diagnoserControl reports one diagnostic about its own work.
type diagnoserControl struct{ fileControl }

func (diagnoserControl) Diagnostics() []report.Diagnostic {
	return []report.Diagnostic{{Level: report.DiagnosticWarning, Code: "control_note", Message: "a note of the control"}}
}

func TestScanReportsTheDiagnosticsOfAControl(t *testing.T) {
	f := newFixture(t)
	o := f.options(t, project(t), &fakeEnricher{}, Control{ID: "noted", Plugin: diagnoserControl{}})
	res := runScan(t, o)
	var got []string
	for _, d := range diagnosticsOf(t, res) {
		if d.Code == "control_note" {
			got = append(got, d.Component+": "+d.Message)
		}
	}
	assert.Equal(t, []string{"noted: a note of the control"}, got)
}

// TestPullRequestModeComparesAGitLFSObjectWithItsPointer commits a Git LFS
// pointer at the base. A checkout with Git LFS holds the object that the
// pointer names, so the model file is unchanged.
func TestPullRequestModeComparesAGitLFSObjectWithItsPointer(t *testing.T) {
	object := "\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
	sum := sha256.Sum256([]byte(object))
	pointer := fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%x\nsize %d\n", sum, len(object))
	cases := []struct {
		name, head string
		want       model.Change
	}{
		{"the object of the pointer", object, model.ChangeUnchanged},
		{"other bytes of the same size", strings.Replace(object, "id", "sh", 1), model.ChangeModified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := gitbasetest.Repo(t, map[string]string{"model.pkl": pointer, "README.md": "a\n"})
			write(t, dir, "model.pkl", tc.head)
			write(t, dir, "README.md", "b\n")
			f := newFixture(t)
			o := f.options(t, dir, &fakeEnricher{})
			o.BaseRef = "HEAD"
			res := runScan(t, o)
			changes := map[string]model.Change{}
			for m, err := range res.Scan.Manifests(context.Background()) {
				require.NoError(t, err)
				changes[m.Path] = m.Change
			}
			assert.Equal(t, tc.want, changes["model.pkl"])
		})
	}
}

// TestPullRequestModeSniffsAFileBeforeItCopiesTheBase scans a change with
// an ordinary data file and a renamed model, both with a name that a
// renamed model can have. vet copies and hashes only the model.
func TestPullRequestModeSniffsAFileBeforeItCopiesTheBase(t *testing.T) {
	dir := gitbasetest.Repo(t, map[string]string{
		"calibration.dat": strings.Repeat("0.12,0.98,0.33\n", 1000),
		"weights.dat":     "\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R.",
		"README.md":       "a\n",
	})
	write(t, dir, "README.md", "b\n")
	f := newFixture(t)
	o := f.options(t, dir, &fakeEnricher{})
	o.BaseRef = "HEAD"
	runScan(t, o)

	files, err := filepath.Glob(filepath.Join(f.store.StateDir(), baseDir, "*.json"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	data, err := os.ReadFile(files[0])
	require.NoError(t, err)
	var kept baseFile
	require.NoError(t, json.Unmarshal(data, &kept))
	assert.Contains(t, kept.Hashes, "weights.dat")
	assert.NotContains(t, kept.Hashes, "calibration.dat")
}
