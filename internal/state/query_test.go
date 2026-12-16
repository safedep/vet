package state

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
)

func seed(t *testing.T) (*Scan, *model.Manifest) {
	t.Helper()
	ctx := context.Background()
	s := openStore(t)
	scan, _ := newScan(t, s, "/repo")
	m := lockfile()
	m.Packages[1].Change = model.ChangeAdded
	require.NoError(t, scan.AddManifest(ctx, "", m))

	py := &model.Manifest{
		ID: "m2", Path: "requirements.txt", Ecosystem: model.EcosystemPyPI, Kind: model.ManifestKindManifest,
		Packages: []*model.Package{{ID: model.MustPackageVersion(model.EcosystemPyPI, "flask", "3.0.0"), Direct: true}},
	}
	require.NoError(t, scan.AddManifest(ctx, "", py))
	return scan, m
}

func TestManifestRoundTrip(t *testing.T) {
	ctx := context.Background()
	scan, m := seed(t)

	got, err := scan.Manifest(ctx, "m1")
	require.NoError(t, err)
	assert.Equal(t, m.Path, got.Path)
	require.Len(t, got.Packages, 2)
	assert.Equal(t, m.Packages[0].ID, got.Packages[0].ID)
	assert.True(t, got.Packages[0].Direct)
	assert.Equal(t, 3, got.Packages[0].Line)
	require.NotNil(t, got.Graph)
	assert.Equal(t, m.Packages[0].ID.Key(), got.Graph.Roots()[0].Key())
	assert.Equal(t, m.Packages[1].ID.Key(), got.Graph.Children(m.Packages[0].ID)[0].Key())

	py, err := scan.Manifest(ctx, "m2")
	require.NoError(t, err)
	assert.Nil(t, py.Graph, "a manifest with no edges has no graph")

	var ids []string
	for mm, err := range scan.Manifests(ctx) {
		require.NoError(t, err)
		ids = append(ids, mm.ID)
	}
	assert.Equal(t, []string{"m1", "m2"}, ids)
}

func TestManifestKeepsTheOpenNodesOfItsGraph(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	scan, _ := newScan(t, s, "/repo")
	a := &model.Package{ID: model.MustPackageVersion(model.EcosystemGo, "example.com/a", "1.0.0")}
	open := &model.Package{ID: model.MustPackageVersion(model.EcosystemGo, "example.com/open", "1.0.0")}
	g := model.NewGraph()
	g.MarkOpen(open.ID)
	g.SetImports()
	m := &model.Manifest{
		ID: "go", Path: "go.mod", Ecosystem: model.EcosystemGo, Kind: model.ManifestKindLockfile,
		Packages: []*model.Package{a, open}, Graph: g,
	}
	require.NoError(t, scan.AddManifest(ctx, "", m))

	got, err := scan.Manifest(ctx, "go")
	require.NoError(t, err)
	require.NotNil(t, got.Graph, "a graph with only an open node is a graph")
	assert.Equal(t, []model.PackageVersion{open.ID}, got.Graph.Open())
	assert.True(t, got.Graph.Imports(), "the scan file keeps a graph of imports")
	assert.True(t, got.Graph.MayReach([]model.PackageVersion{open.ID}, a.ID))

	m.Graph = model.NewGraph()
	require.NoError(t, scan.AddManifest(ctx, "", m))
	got, err = scan.Manifest(ctx, "go")
	require.NoError(t, err)
	assert.Nil(t, got.Graph, "a new write drops the old open nodes")
}

func TestManifestKeepsTheTestRootsOfItsGraph(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	scan, _ := newScan(t, s, "/repo")
	a := &model.Package{ID: model.MustPackageVersion(model.EcosystemGo, "example.com/a", "1.0.0")}
	test := &model.Package{ID: model.MustPackageVersion(model.EcosystemGo, "example.com/test", "1.0.0")}
	g := model.NewGraph()
	g.SetImports()
	g.AddRoot(a.ID)
	g.AddTestRoot(test.ID)
	m := &model.Manifest{
		ID: "go", Path: "go.mod", Ecosystem: model.EcosystemGo, Kind: model.ManifestKindLockfile,
		Packages: []*model.Package{a, test}, Graph: g,
	}
	require.NoError(t, scan.AddManifest(ctx, "", m))

	got, err := scan.Manifest(ctx, "go")
	require.NoError(t, err)
	require.NotNil(t, got.Graph)
	assert.Equal(t, []model.PackageVersion{a.ID, test.ID}, got.Graph.Roots())
	assert.Equal(t, []model.PackageVersion{test.ID}, got.Graph.TestRoots())

	g = model.NewGraph()
	g.AddRoot(test.ID)
	m.Graph = g
	require.NoError(t, scan.AddManifest(ctx, "", m))
	got, err = scan.Manifest(ctx, "go")
	require.NoError(t, err)
	assert.Empty(t, got.Graph.TestRoots(), "a new write drops the old test roots")
}

func TestPackagesQuery(t *testing.T) {
	ctx := context.Background()
	scan, m := seed(t)

	count := func(q plugin.PackageQuery) int {
		n := 0
		for _, err := range scan.Packages(ctx, q) {
			require.NoError(t, err)
			n++
		}
		return n
	}
	assert.Equal(t, 3, count(plugin.PackageQuery{}))
	assert.Equal(t, 2, count(plugin.PackageQuery{ManifestID: "m1"}))
	assert.Equal(t, 1, count(plugin.PackageQuery{Ecosystem: model.EcosystemPyPI}))
	assert.Equal(t, 1, count(plugin.PackageQuery{ChangedOnly: true}))

	m.Packages[1].Insight = &model.Insight{Licenses: []string{"MIT"}}
	require.NoError(t, scan.SaveEnrichments(ctx, []EnrichmentResult{{Package: m.Packages[1], Enricher: "insights", Status: EnrichmentOK}}))
	p, err := scan.Package(ctx, m.Packages[1].ID)
	require.NoError(t, err)
	require.NotNil(t, p.Insight)
	assert.Equal(t, []string{"MIT"}, p.Insight.Licenses)

	_, err = scan.Package(ctx, model.MustPackageVersion(model.EcosystemNpm, "none", "1"))
	assert.ErrorIs(t, err, ErrNotFound)

	var deps []string
	for d, err := range scan.Dependents(ctx, m.Packages[1].ID) {
		require.NoError(t, err)
		deps = append(deps, d.ID.RawName())
	}
	assert.Equal(t, []string{"a"}, deps)

	var lacking []string
	for p, err := range scan.PackagesLacking(ctx, "insights") {
		require.NoError(t, err)
		lacking = append(lacking, p.ID.RawName())
	}
	assert.Equal(t, []string{"a", "flask"}, lacking)
}

// TestLocalPackagesKeepTheFlagOfEachManifest reads one package that one
// manifest builds from its own tree and another takes from a registry.
func TestLocalPackagesKeepTheFlagOfEachManifest(t *testing.T) {
	ctx := context.Background()
	scan, _ := newScan(t, openStore(t), "/repo")
	rack := model.MustPackageVersion(model.EcosystemRubyGems, "rack", "1.0.0")
	for _, m := range []*model.Manifest{
		{ID: "path", Path: "engine/Gemfile.lock", Kind: model.ManifestKindLockfile, Packages: []*model.Package{{ID: rack, Local: true}}},
		{ID: "gem", Path: "Gemfile.lock", Kind: model.ManifestKindLockfile, Packages: []*model.Package{{ID: rack, Resolved: `"local":true`}}},
	} {
		require.NoError(t, scan.AddManifest(ctx, "", m))
	}

	got, err := scan.LocalPackages(ctx)
	require.NoError(t, err)
	assert.Equal(t, map[ManifestPackage]bool{{ManifestID: "path", Key: rack.Key()}: true}, got)
}

func TestFindingsQueryOrder(t *testing.T) {
	ctx := context.Background()
	scan, m := seed(t)

	mk := func(control string, sev finding.Severity, p *model.Package) finding.Finding {
		return finding.ForPackage(finding.Meta{ControlID: control, Family: finding.FamilyHygiene, Severity: sev, Title: "t"}, m.Path, p, finding.Key{})
	}
	low := mk("z-low", finding.SeverityLow, m.Packages[0])
	crit := mk("a-crit", finding.SeverityCritical, m.Packages[1])
	sup := mk("m-sup", finding.SeverityHigh, m.Packages[0])
	sup.Suppression = &finding.Suppression{Reason: "ok"}
	attack := mk("y-attack", finding.SeverityMedium, m.Packages[1])
	attack.Attack = &finding.Attack{}
	require.NoError(t, scan.AddFindings(ctx, m.ID, []finding.Finding{low, crit, sup, attack}))

	var got []string
	for f, err := range scan.Findings(ctx, plugin.FindingQuery{}) {
		require.NoError(t, err)
		got = append(got, f.ControlID)
	}
	assert.Equal(t, []string{"y-attack", "a-crit", "z-low"}, got, "an attack comes first, as in finding.Compare")

	got = nil
	for f, err := range scan.Findings(ctx, plugin.FindingQuery{IncludeSuppressed: true, MinSeverity: finding.SeverityHigh}) {
		require.NoError(t, err)
		got = append(got, f.ControlID)
	}
	assert.Equal(t, []string{"a-crit", "m-sup"}, got)

	mid, err := scan.FindingManifest(ctx, crit.ID)
	require.NoError(t, err)
	assert.Equal(t, "m1", mid)

	unevaluated, err := scan.UnevaluatedManifests(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"m2"}, unevaluated)
}
