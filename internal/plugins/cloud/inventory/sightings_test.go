package inventory

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	controltowerv1pb "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/safedep/vet/v2/internal/plugins/internal/egress"
	"github.com/safedep/vet/v2/internal/plugins/sources/endpoint"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

var (
	root  = string(filepath.Separator)
	home  = filepath.Join(root, "home", "alice")
	homes = []plugin.Home{
		{Path: home, User: &report.InventoryUser{Name: "alice", UID: "501"}},
		{Path: filepath.Join(root, "home", "bob"), User: &report.InventoryUser{Name: "bob", UID: "502"}},
	}
)

func pkg(t *testing.T, eco model.Ecosystem, name, ver string) model.PackageVersion {
	t.Helper()
	id, err := model.NewPackageVersion(eco, name, ver)
	require.NoError(t, err)
	return id
}

func manifest(id, path string, kind model.ManifestKind, extractor string) *model.Manifest {
	return &model.Manifest{ID: id, Path: path, Kind: kind, Extractor: extractor}
}

// entry gives one package in each manifest, with the same fields in each.
func entry(id model.PackageVersion, p model.Package, manifestIDs ...string) Package {
	p.ID = id
	local := map[state.ManifestPackage]bool{}
	for _, m := range manifestIDs {
		local[state.ManifestPackage{ManifestID: m, Key: id.Key()}] = p.Local
	}
	return PackageOf(&report.PackageEntry{PURL: id.PURL(), ManifestIDs: manifestIDs, Package: p}, local)
}

func TestLocationOf(t *testing.T) {
	const (
		unset       = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_RELATION_UNSPECIFIED
		direct      = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_RELATION_DIRECT
		transitive  = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_RELATION_TRANSITIVE
		noGroup     = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_DEPENDENCY_GROUP_UNSPECIFIED
		production  = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_DEPENDENCY_GROUP_PRODUCTION
		development = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_DEPENDENCY_GROUP_DEVELOPMENT
		system      = controltowerv1pb.InventoryScope_INVENTORY_SCOPE_SYSTEM
		project     = controltowerv1pb.InventoryScope_INVENTORY_SCOPE_PROJECT
	)
	npmGlobal := filepath.Join(home, ".npm-global", "lib", "node_modules")
	cases := []struct {
		name     string
		m        *model.Manifest
		p        model.Package
		none     bool
		path     string
		kind     controltowerv1pb.VetInventoryEvent_PackageDetail_Location_ManifestKind
		scope    controltowerv1pb.InventoryScope
		user     string
		relation controltowerv1pb.VetInventoryEvent_PackageDetail_Location_Relation
		group    controltowerv1pb.VetInventoryEvent_PackageDetail_Location_DependencyGroup
	}{
		{
			name: "a machine package folder in a home", m: manifest("m", npmGlobal, model.ManifestKindEndpoint, "endpoint/npm-global"),
			p: model.Package{Direct: true}, path: npmGlobal, kind: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_HOME_FOLDER,
			scope: system, user: "alice", relation: unset, group: noGroup,
		},
		{
			name: "a machine-wide package folder", m: manifest("m", filepath.Join(root, "usr", "lib", "node_modules"), model.ManifestKindEndpoint, "endpoint/npm-global"),
			path: filepath.Join(root, "usr", "lib", "node_modules"), kind: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_GLOBAL_FOLDER,
			scope: system, relation: unset, group: noGroup,
		},
		{
			name: "an installed package of a project, by its path from the volume root",
			m:    manifest("m", "home/bob/code/app/node_modules/a/package.json", model.ManifestKindInstalled, "javascript/nodemodules"),
			p:    model.Package{Direct: true, Dev: true}, path: filepath.Join(root, "home", "bob", "code", "app", "node_modules", "a", "package.json"),
			kind: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_INSTALLED, scope: project, user: "bob",
			relation: unset, group: noGroup,
		},
		{
			name: "a direct production package of a lockfile", m: manifest("m", "srv/app/package-lock.json", model.ManifestKindLockfile, "javascript/packagelockjson"),
			p: model.Package{Direct: true}, path: filepath.Join(root, "srv", "app", "package-lock.json"),
			kind: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_LOCKFILE, scope: project, relation: direct, group: production,
		},
		{
			name: "a transitive development package of a manifest", m: manifest("m", "home/alice/app/requirements.txt", model.ManifestKindManifest, "python/requirements"),
			p: model.Package{Dev: true}, path: filepath.Join(home, "app", "requirements.txt"),
			kind: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_MANIFEST, scope: project, user: "alice", relation: transitive, group: development,
		},
		{
			name: "an SBOM", m: manifest("m", "home/alice/bom.cdx.json", model.ManifestKindSBOM, "sbom/cdx"),
			p: model.Package{Direct: true}, path: filepath.Join(home, "bom.cdx.json"),
			kind: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_SBOM, scope: project, user: "alice", relation: direct, group: production,
		},
		{
			name: "a folder whose name starts with the name of a home", m: manifest("m", filepath.Join(root, "home", "alice2", "go", "bin", "x"), model.ManifestKindEndpoint, "endpoint/go-bin"),
			path: filepath.Join(root, "home", "alice2", "go", "bin", "x"), kind: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_GLOBAL_FOLDER,
			scope: system, relation: unset, group: noGroup,
		},
		{
			name: "a lockfile by its absolute path with slashes, as the engine gives it on Windows",
			m:    manifest("m", filepath.ToSlash(filepath.Join(home, "app", "package-lock.json")), model.ManifestKindLockfile, "javascript/packagelockjson"),
			p:    model.Package{Direct: true}, path: filepath.Join(home, "app", "package-lock.json"),
			kind: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_LOCKFILE, scope: project, user: "alice", relation: direct, group: production,
		},
		{name: "an IDE extension", m: manifest("m", filepath.Join(home, ".vscode", "extensions", "extensions.json"), model.ManifestKindEndpoint, endpoint.ExtensionsExtractor), none: true},
		{name: "a workflow", m: manifest("m", "home/alice/app/.github/workflows/ci.yml", model.ManifestKindWorkflow, "github/actions"), none: true},
		{name: "an image", m: manifest("m", "img", model.ManifestKindImage, "image"), none: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := locationOf(tc.m, &tc.p, root, sortedHomes(homes))
			if tc.none {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tc.path, got.GetManifestPath())
			assert.Equal(t, tc.m.Extractor, got.GetExtractor())
			assert.Equal(t, tc.kind, got.GetManifestKind())
			assert.Equal(t, tc.scope, got.GetScope())
			assert.Equal(t, tc.user, got.GetUser())
			assert.Equal(t, tc.relation, got.GetRelation())
			assert.Equal(t, tc.group, got.GetDependencyGroup())
		})
	}
}

func TestVersions(t *testing.T) {
	leftPad := pkg(t, model.EcosystemNpm, "left-pad", "1.3.0")
	lock := manifest("lock", "home/alice/app/package-lock.json", model.ManifestKindLockfile, "javascript/packagelockjson")
	dev := manifest("dev", "home/bob/app/package-lock.json", model.ManifestKindLockfile, "javascript/packagelockjson")
	global := manifest("global", filepath.Join(home, ".npm-global", "lib", "node_modules"), model.ManifestKindEndpoint, "endpoint/npm-global")
	ext := manifest("ext", filepath.Join(home, ".vscode", "extensions", "extensions.json"), model.ManifestKindEndpoint, endpoint.ExtensionsExtractor)
	cases := []struct {
		name      string
		manifests []*model.Manifest
		packages  []Package
		want      int
		locations int
	}{
		{
			name:      "one version in the homes of two users gives one version with both locations",
			manifests: []*model.Manifest{lock, dev, global},
			packages:  []Package{entry(leftPad, model.Package{Direct: true}, "lock", "dev", "global")},
			want:      1, locations: 3,
		},
		{
			name:      "a version that only an extension manifest holds gives none",
			manifests: []*model.Manifest{ext},
			packages:  []Package{entry(pkg(t, model.EcosystemVSCode, "ms-python.python", "2023.20.0"), model.Package{Direct: true}, "ext")},
		},
		{
			name:      "a package with no version gives none",
			manifests: []*model.Manifest{lock},
			packages:  []Package{entry(pkg(t, model.EcosystemNpm, "left-pad", ""), model.Package{}, "lock")},
		},
		{
			name:      "a local package gives none",
			manifests: []*model.Manifest{lock},
			packages:  []Package{entry(leftPad, model.Package{Local: true}, "lock")},
		},
		{
			name:      "a version that one manifest builds and one takes from a registry gives the registry location",
			manifests: []*model.Manifest{lock, dev},
			packages: []Package{{ID: leftPad, Uses: []PackageUse{
				{ManifestID: "lock", Direct: true, Local: true}, {ManifestID: "dev", Direct: true},
			}}},
			want: 1, locations: 1,
		},
		{
			name:      "an ecosystem whose names vet keeps on the machine gives none",
			manifests: []*model.Manifest{lock},
			packages:  []Package{entry(pkg(t, model.EcosystemHuggingFace, "acme/model", "1"), model.Package{}, "lock")},
		},
		{
			name:      "a version longer than SafeDep Cloud records gives none",
			manifests: []*model.Manifest{lock},
			packages:  []Package{entry(pkg(t, model.EcosystemNpm, "left-pad", "1.0.0-"+strings.Repeat("a", 100)), model.Package{}, "lock")},
		},
		{
			name:      "a manifest that the audit does not hold gives no location",
			manifests: []*model.Manifest{},
			packages:  []Package{entry(leftPad, model.Package{}, "lock")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := versions(Audit{Manifests: tc.manifests, Packages: tc.packages, Root: root, Homes: homes})
			require.Len(t, got, tc.want)
			if tc.want == 0 {
				return
			}
			assert.Equal(t, state.SentVersion{Ecosystem: "ECOSYSTEM_NPM", Name: "left-pad", Version: "1.3.0"}, got[0].id)
			assert.Len(t, got[0].locations, tc.locations)
		})
	}
}

// TestVersionsReadTheLocalFlagOfEachManifest puts one gem in the PATH
// section of one Gemfile.lock and in the GEM section of another. It reads
// them from the scan state as the runner does. The package record keeps
// the flag of the first manifest, so the sighting must get the flag of
// each manifest from the state.
func TestVersionsReadTheLocalFlagOfEachManifest(t *testing.T) {
	ctx := context.Background()
	rack := pkg(t, model.EcosystemRubyGems, "rack", "1.0.0")
	local := manifest("path", "srv/engine/Gemfile.lock", model.ManifestKindLockfile, "ruby/gemfilelock")
	registry := manifest("gem", "srv/app/Gemfile.lock", model.ManifestKindLockfile, "ruby/gemfilelock")
	for _, order := range [][]*model.Manifest{{local, registry}, {registry, local}} {
		t.Run("the "+order[0].ID+" manifest first", func(t *testing.T) {
			store, err := state.Open(ctx, state.Options{StateDir: t.TempDir()})
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, store.Close()) })
			scan, _, err := store.CreateScan(ctx, state.NewScan{TargetKey: "/", TargetLabel: "/", Kind: report.ScanKindEndpoint, OptionsHash: "h", VetVersion: "test"})
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, scan.Close()) })
			for _, m := range order {
				m := *m
				m.Packages = []*model.Package{{ID: rack, Direct: true, Local: m.ID == local.ID}}
				require.NoError(t, scan.AddManifest(ctx, "", &m))
			}

			a, err := ReadAudit(ctx, scan, "s")
			require.NoError(t, err)
			a.Root = root
			got, _ := versions(a)
			require.Len(t, got, 1)
			require.Len(t, got[0].locations, 1)
			assert.Equal(t, filepath.Join(root, "srv", "app", "Gemfile.lock"), got[0].locations[0].GetManifestPath())
		})
	}
}

// TestVersionsKeyByTheWire guards the sent set against a new identity
// rule in vet or dry: the key is the identity on the wire, not the
// PackageKey, which holds the rule version.
func TestVersionsKeyByTheWire(t *testing.T) {
	id := pkg(t, model.EcosystemPyPI, "Django_Rest", "3.0")
	got, _ := versions(Audit{
		Manifests: []*model.Manifest{manifest("m", "srv/requirements.txt", model.ManifestKindManifest, "python/requirements")},
		Packages:  []Package{entry(id, model.Package{Direct: true}, "m")},
		Root:      root,
	})
	require.Len(t, got, 1)
	assert.Equal(t, state.SentVersion{Ecosystem: "ECOSYSTEM_PYPI", Name: "Django_Rest", Version: "3.0"}, got[0].id)
	assert.NotContains(t, string(id.Key()), "Django_Rest", "the PackageKey is the canonical form, so it is not the key")
}

func TestPlan(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	loc := locationOf(manifest("m", "srv/package-lock.json", model.ManifestKindLockfile, "javascript/packagelockjson"),
		&model.Package{Direct: true}, root, nil)
	other := locationOf(manifest("m2", "srv/b/package-lock.json", model.ManifestKindLockfile, "javascript/packagelockjson"),
		&model.Package{Direct: true}, root, nil)
	v := version{id: state.SentVersion{Ecosystem: "ECOSYSTEM_NPM", Name: "a", Version: "1"}, locations: []*location{loc}}
	day := time.Duration(baselineDay("m-1", v.id)) * 24 * time.Hour
	sentAt := func(age time.Duration) map[state.SentVersion]state.Sent {
		return map[state.SentVersion]state.Sent{v.id: {Digest: digest(v.locations), SentAt: now.Add(-age)}}
	}
	cases := []struct {
		name  string
		found []version
		sent  map[state.SentVersion]state.Sent
		want  []reason
	}{
		{name: "no sent set", found: []version{v}, want: []reason{reasonNew}},
		{name: "the same locations before the baseline day", found: []version{v}, sent: sentAt(day - time.Minute)},
		{name: "the baseline day", found: []version{v}, sent: sentAt(day), want: []reason{reasonBaseline}},
		{
			name: "other locations", found: []version{{id: v.id, locations: []*location{loc, other}}}, sent: sentAt(time.Hour),
			want: []reason{reasonChanged},
		},
		{name: "a version that the audit does not find", sent: sentAt(40 * 24 * time.Hour)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []reason
			for _, s := range plan(tc.found, tc.sent, "m-1", now) {
				got = append(got, s.reason)
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestBaselineDay(t *testing.T) {
	seen := map[int]bool{}
	for i := range 2000 {
		id := state.SentVersion{Ecosystem: "ECOSYSTEM_NPM", Name: fmt.Sprintf("p%d", i), Version: "1"}
		day := baselineDay("m-1", id)
		require.GreaterOrEqual(t, day, 23)
		require.LessOrEqual(t, day, 30, "SafeDep Cloud holds a version for 35 days, so the baseline comes by day 30")
		assert.Equal(t, day, baselineDay("m-1", id), "the day is stable")
		seen[day] = true
	}
	assert.Len(t, seen, 8, "the baselines spread over the 8 days")
}

func TestSightingEventCapsTheLocations(t *testing.T) {
	var locs []*location
	for i := range 101 {
		locs = append(locs, locationOf(manifest("m", fmt.Sprintf("srv/app%03d/package-lock.json", i), model.ManifestKindLockfile, "javascript/packagelockjson"),
			&model.Package{}, root, nil))
	}
	long := []*location{}
	for i := range 20 {
		long = append(long, locationOf(manifest("m", fmt.Sprintf("srv/%d/%s/package-lock.json", i, strings.Repeat("d", 4000)), model.ManifestKindLockfile, "x"),
			&model.Package{}, root, nil))
	}
	wire, err := egress.Wire(pkg(t, model.EcosystemNpm, "a", "1"))
	require.NoError(t, err)
	cases := []struct {
		name string
		locs []*location
		want int
	}{
		{name: "more than 100 locations", locs: locs, want: 100},
		{name: "long paths", locs: long, want: maxLocationBytes / proto.Size(long[0])},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := sightingEvent(sighting{version: version{wire: wire, locations: tc.locs}, reason: reasonNew}, "alice")
			p := ev.GetItemObserved().GetPackage()
			assert.Len(t, p.GetLocations(), tc.want)
			assert.Equal(t, uint32(len(tc.locs)), p.GetLocationCount(), "the count keeps the total")
			assert.Equal(t, tc.locs[0].GetManifestPath(), p.GetLocations()[0].GetManifestPath(), "vet keeps the first locations")
		})
	}
}

func TestAccountOf(t *testing.T) {
	cases := []struct {
		name   string
		lookup func() (*user.User, error)
		want   string
	}{
		{name: "the account", lookup: func() (*user.User, error) { return &user.User{Username: "alice"}, nil }, want: "alice"},
		{name: "no account", lookup: func() (*user.User, error) { return nil, errors.New("unknown userid 1001") }, want: "uid:1001"},
		{name: "an empty name", lookup: func() (*user.User, error) { return &user.User{}, nil }, want: "uid:1001"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, accountOf(tc.lookup, 1001))
		})
	}
}

// TestDigestIsPinned fails when the form of the digest changes. A new form
// makes each endpoint send each version again as changed.
func TestDigestIsPinned(t *testing.T) {
	loc := controltowerv1pb.VetInventoryEvent_PackageDetail_Location_builder{
		ManifestPath: "/srv/app/package-lock.json", ManifestKind: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_LOCKFILE,
		Extractor: "javascript/packagelockjson", Scope: controltowerv1pb.InventoryScope_INVENTORY_SCOPE_PROJECT, User: "alice",
		Relation:        controltowerv1pb.VetInventoryEvent_PackageDetail_Location_RELATION_DIRECT,
		DependencyGroup: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_DEPENDENCY_GROUP_PRODUCTION,
	}.Build()
	assert.Equal(t, "a0ce4caf19bb199853155a1449451d4eca5e886781d6191d1cb888316df586ae", digest([]*location{loc}))
}

// TestPlanSeesEachLocation guards the digest against a cut at the 100
// locations of the event: a change past them is still a change.
func TestPlanSeesEachLocation(t *testing.T) {
	var locs []*location
	for i := range 101 {
		locs = append(locs, locationOf(manifest("m", fmt.Sprintf("srv/app%03d/package-lock.json", i), model.ManifestKindLockfile, "javascript/packagelockjson"),
			&model.Package{}, root, nil))
	}
	id := state.SentVersion{Ecosystem: "ECOSYSTEM_NPM", Name: "a", Version: "1"}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	sent := map[state.SentVersion]state.Sent{id: {Digest: digest(locs), SentAt: now}}
	moved := slices.Clone(locs)
	moved[100] = locationOf(manifest("m", "srv/other/package-lock.json", model.ManifestKindLockfile, "javascript/packagelockjson"), &model.Package{}, root, nil)

	got := plan([]version{{id: id, locations: moved}}, sent, "m-1", now)
	require.Len(t, got, 1)
	assert.Equal(t, reasonChanged, got[0].reason)
}

// TestVersionsSkipsWhatSafeDepCloudRefuses guards the batch: SafeDep Cloud
// refuses a whole batch for a name or a version that its store cannot
// hold, such as a NUL from the lockfile of a cloned repository.
func TestVersionsSkipsWhatSafeDepCloudRefuses(t *testing.T) {
	lock := manifest("lock", "srv/package-lock.json", model.ManifestKindLockfile, "javascript/packagelockjson")
	cases := []struct {
		name, pkg, version string
		refused            bool
	}{
		{name: "a plain name", pkg: "left-pad", version: "1.3.0"},
		{name: "a NUL in the name", pkg: "left\x00pad", version: "1.3.0", refused: true},
		{name: "a line feed in the name", pkg: "left\npad", version: "1.3.0", refused: true},
		{name: "a DEL in the name", pkg: "left\x7fpad", version: "1.3.0", refused: true},
		{name: "a tab in the version", pkg: "left-pad", version: "1.3.0\t", refused: true},
		{name: "a NUL in the version", pkg: "left-pad", version: "1\x003", refused: true},
		{name: "a long version", pkg: "left-pad", version: "1.0.0-" + strings.Repeat("a", 100), refused: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, err := model.NewPackageVersion(model.EcosystemNpm, tc.pkg, tc.version)
			require.NoError(t, err)
			got, refused := versions(Audit{Manifests: []*model.Manifest{lock}, Packages: []Package{entry(id, model.Package{}, "lock")}, Root: root})
			if tc.refused {
				assert.Empty(t, got)
				assert.Equal(t, 1, refused, "the skip warning counts the version")
				return
			}
			assert.Len(t, got, 1)
			assert.Zero(t, refused)
		})
	}
}
