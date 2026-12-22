package hygiene_test

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/controls/hygiene"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/plugin/plugintest"
)

func npm(name, version string) model.PackageVersion {
	return model.MustPackageVersion(model.EcosystemNpm, name, version)
}

func ids(t *testing.T, opts map[string]any, m *model.Manifest) []string {
	t.Helper()
	c, err := hygiene.New(plugin.MapConfig(opts))
	require.NoError(t, err)
	var out []string
	for _, f := range plugintest.TestControl(t, c, m, nil) {
		out = append(out, f.ControlID)
	}
	return out
}

func TestInsightChecks(t *testing.T) {
	cases := []struct {
		name string
		opts map[string]any
		pkg  *model.Package
		want []string
	}{
		{"no data", nil, &model.Package{ID: npm("a", "1.0.0")}, nil},
		{"deprecated", nil, &model.Package{ID: npm("a", "1.0.0"), Enrichment: model.Enrichment{Insight: &model.Insight{Deprecated: true}}}, []string{hygiene.IDDeprecated}},
		{"provenance lost", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{}}, PreviousInsight: &model.Insight{Provenance: true},
		}, []string{hygiene.IDProvenanceLost}},
		{"provenance kept", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Provenance: true}}, PreviousInsight: &model.Insight{Provenance: true},
		}, nil},
		{"license change", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"AGPL-3.0-only"}}}, PreviousInsight: &model.Insight{Licenses: []string{"MIT"}},
		}, []string{hygiene.IDLicenseChange}},
		{"relicensed to source-available", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"SSPL-1.0"}}}, PreviousInsight: &model.Insight{Licenses: []string{"Apache-2.0"}},
		}, []string{hygiene.IDRelicensed}},
		{"relicensed to no license", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"NONE"}}}, PreviousInsight: &model.Insight{Licenses: []string{"MIT"}},
		}, []string{hygiene.IDRelicensed}},
		{"permissive license with no SPDX flag", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"PSF-2.0"}}}, PreviousInsight: &model.Insight{Licenses: []string{"Python-2.0"}},
		}, []string{hygiene.IDLicenseChange}},
		{"a choice that does not limit use", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"MIT OR BUSL-1.1"}}}, PreviousInsight: &model.Insight{Licenses: []string{"MIT"}},
		}, []string{hygiene.IDLicenseChange}},
		{"NONE beside an id", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"MIT", "NONE"}}}, PreviousInsight: &model.Insight{Licenses: []string{"MIT"}},
		}, []string{hygiene.IDLicenseChange}},
		{"to a license that is not known", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"Custom"}}}, PreviousInsight: &model.Insight{Licenses: []string{"MIT"}},
		}, []string{hygiene.IDLicenseChange}},
		{"between licenses that limit use", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"BUSL-1.1"}}}, PreviousInsight: &model.Insight{Licenses: []string{"SSPL-1.0"}},
		}, []string{hygiene.IDLicenseChange}},
		{"to non-commercial", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"CC-BY-NC-4.0"}}}, PreviousInsight: &model.Insight{Licenses: []string{"CC-BY-4.0"}},
		}, []string{hygiene.IDRelicensed}},
		{"same licenses in another order", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"MIT", "Apache-2.0"}}}, PreviousInsight: &model.Insight{Licenses: []string{"Apache-2.0", "MIT"}},
		}, nil},
		{"same expression in another order", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"Apache-2.0 OR MIT"}}}, PreviousInsight: &model.Insight{Licenses: []string{"MIT OR Apache-2.0"}},
		}, nil},
		{"deprecated id of the same license", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"GPL-3.0-only"}}}, PreviousInsight: &model.Insight{Licenses: []string{"GPL-3.0"}},
		}, nil},
		{"no license before and after", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"NONE"}}}, PreviousInsight: &model.Insight{Licenses: []string{"NONE"}},
		}, nil},
		{"OR becomes AND", nil, &model.Package{
			ID: npm("a", "2.0.0"), Change: model.ChangeUpgraded, PreviousVersion: "1.0.0",
			Enrichment: model.Enrichment{Insight: &model.Insight{Licenses: []string{"MIT AND GPL-3.0-only"}}}, PreviousInsight: &model.Insight{Licenses: []string{"MIT OR GPL-3.0-only"}},
		}, []string{hygiene.IDLicenseChange}},
		{"low scorecard", nil, &model.Package{ID: npm("a", "1.0.0"), Enrichment: model.Enrichment{Insight: &model.Insight{Scorecard: &model.Scorecard{Score: 2.1}}}}, []string{hygiene.IDScorecardLow}},
		{"scorecard over the option", map[string]any{"min_scorecard": 2.0}, &model.Package{ID: npm("a", "1.0.0"), Enrichment: model.Enrichment{Insight: &model.Insight{Scorecard: &model.Scorecard{Score: 2.1}}}}, nil},
		{"git source", nil, &model.Package{ID: npm("a", "1.0.0"), Resolved: "git+https://github.com/o/a.git#abc"}, []string{hygiene.IDNonRegistry}},
		{"removed package", nil, &model.Package{ID: npm("a", "1.0.0"), Change: model.ChangeRemoved, Enrichment: model.Enrichment{Insight: &model.Insight{Deprecated: true}}}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &model.Manifest{ID: "m", Path: "yarn.lock", Kind: model.ManifestKindLockfile, Packages: []*model.Package{tc.pkg}}
			assert.Equal(t, tc.want, ids(t, tc.opts, m))
		})
	}
}

const lock = `{"lockfileVersion": 3, "packages": {
  "": {"name": "app"},
  "node_modules/esbuild": {"version": "0.20.0", "hasInstallScript": true},
  "node_modules/@scope/native": {"version": "1.0.0", "hasInstallScript": true},
  "node_modules/left-pad": {"version": "1.3.0"}
}}`

const pkgJSON = `{
  "name": "app",
  "dependencies": {
    "left-pad": "^1.3.0",
    "mylib": "github:me/mylib",
    "local": "file:../local",
    "anything": "*"
  }
}`

func TestFileChecks(t *testing.T) {
	root := fstest.MapFS{
		"package-lock.json": {Data: []byte(lock)},
		"package.json":      {Data: []byte(pkgJSON)},
		"requirements.txt":  {Data: []byte("requests==2.32.0\ngit+https://github.com/o/r.git#egg=r\n# a comment\n-e ./local\n")},
	}
	m := &model.Manifest{
		ID: "m", Path: "package-lock.json", Kind: model.ManifestKindLockfile, Root: root,
		Packages: []*model.Package{
			{ID: npm("esbuild", "0.20.0"), Change: model.ChangeAdded},
			{ID: model.MustPackageVersion(model.EcosystemNpm, "@scope/native", "1.0.0"), Change: model.ChangeUpgraded},
			{ID: npm("left-pad", "1.3.0"), Change: model.ChangeAdded},
		},
	}
	got := ids(t, nil, m)
	assert.ElementsMatch(t, []string{
		hygiene.IDInstallScripts, hygiene.IDInstallScripts,
		hygiene.IDNonRegistry, hygiene.IDNonRegistry, hygiene.IDNonRegistry,
	}, got)

	m.Packages[0].Change, m.Packages[1].Change = model.ChangeNone, model.ChangeNone
	assert.NotContains(t, ids(t, nil, m), hygiene.IDInstallScripts, "a full scan has no new dependency")

	req := &model.Manifest{ID: "r", Path: "requirements.txt", Kind: model.ManifestKindManifest, Extractor: "python/requirements", Root: root}
	assert.Equal(t, []string{hygiene.IDNonRegistry, hygiene.IDNonRegistry}, ids(t, nil, req))

	installed := fstest.MapFS{"node_modules/x/package.json": {Data: []byte(pkgJSON)}}
	inst := &model.Manifest{
		ID: "i", Path: "node_modules/x/package.json", Kind: model.ManifestKindInstalled, Root: installed,
		Packages: []*model.Package{{ID: npm("x", "1.0.0")}},
	}
	assert.Empty(t, ids(t, nil, inst), "the package.json of an installed package declares the dependencies of that package")
}

func TestOptions(t *testing.T) {
	_, err := hygiene.New(plugin.MapConfig(map[string]any{"min_scorecard": 11.0}))
	assert.Error(t, err)
	_, err = hygiene.New(plugin.MapConfig(map[string]any{"nope": 1}))
	assert.Error(t, err)
}

// TestNonRegistryFindingsHoldNoToken holds that a finding on a git or URL
// source shows the URL with no user and no token. A lockfile, a
// package.json and a requirements.txt can hold the token of a private
// repository or index, and the finding goes into each report.
func TestNonRegistryFindingsHoldNoToken(t *testing.T) {
	const (
		resolved = "git+https://x-access-token:s3cr3t@github.com/acme/private.git#abc" // trufflehog:ignore
		spec     = "git+https://x-access-token:s3cr3t@github.com/a/b.git#v1"           // trufflehog:ignore
		direct   = "pkg @ git+https://user:s3cr3t@host.example/x/y"                    // trufflehog:ignore
		short    = "-i https://user:s3cr3t@host.example/simple"                        // trufflehog:ignore
	)
	root := fstest.MapFS{
		"package-lock.json": {Data: []byte(`{"lockfileVersion": 3, "packages": {}}`)},
		"package.json":      {Data: []byte("{\n  \"dependencies\": {\n    \"b\": \"" + spec + "\"\n  }\n}\n")},
		"requirements.txt":  {Data: []byte(short + "\n" + direct + "\n")},
	}
	lock := &model.Manifest{
		ID: "m", Path: "package-lock.json", Kind: model.ManifestKindLockfile, Root: root,
		Packages: []*model.Package{{ID: npm("private", "1.0.0"), Resolved: resolved}},
	}
	req := &model.Manifest{ID: "r", Path: "requirements.txt", Kind: model.ManifestKindManifest, Extractor: "python/requirements", Root: root}
	c, err := hygiene.New(plugin.MapConfig(nil))
	require.NoError(t, err)

	var titles []string
	for _, m := range []*model.Manifest{lock, req} {
		for _, f := range plugintest.TestControl(t, c, m, nil) {
			text := f.Title + f.Description
			if f.Locus != nil {
				text += f.Locus.Snippet
			}
			assert.NotContains(t, text, "s3cr3t", f.Title)
			titles = append(titles, f.Title)
		}
	}
	assert.ElementsMatch(t, []string{
		"private comes from git+https://github.com/acme/private.git#abc",
		"b comes from git+https://github.com/a/b.git#v1",
		"-i https://host.example/simple comes from -i https://host.example/simple",
		"pkg @ git+https://host.example/x/y comes from pkg @ git+https://host.example/x/y",
	}, titles)
}

// TestNonRegistryFindingIDsStayTheSame holds the ids of the findings on a
// source with no token. The git user of git+ssh://git@github.com/a/b.git
// is not a secret, and npm writes it for each git dependency. A changed id
// breaks a suppression by id, and a pull request comment shows the finding
// as new. The ids are the ones of the release before the redaction. A
// lockfile finding keeps its id even for a source with a token.
func TestNonRegistryFindingIDsStayTheSame(t *testing.T) {
	root := fstest.MapFS{
		"package-lock.json": {Data: []byte(`{"lockfileVersion": 3, "packages": {}}`)},
		"package.json":      {Data: []byte("{\n  \"dependencies\": {\n    \"ssh\": \"git+ssh://git@github.com/a/ssh.git#abc\",\n    \"web\": \"https://h.example/a/web-1.0.0.tgz\"\n  }\n}\n")},
		"requirements.txt":  {Data: []byte("ssh @ git+ssh://git@github.com/a/ssh.git@abc\nweb @ https://h.example/web-1.0.0-py3-none-any.whl\n")},
	}
	lock := &model.Manifest{
		ID: "m", Path: "package-lock.json", Kind: model.ManifestKindLockfile, Root: root,
		Packages: []*model.Package{
			{ID: npm("ssh", "1.0.0"), Resolved: "git+ssh://git@github.com/a/ssh.git#abc"},
			{ID: npm("web", "1.0.0"), Resolved: "git+https://github.com/a/web.git#abc"},
			{ID: npm("tok", "1.0.0"), Resolved: "git+https://x-access-token:s3cr3t@github.com/a/tok.git#abc"}, // trufflehog:ignore
		},
	}
	req := &model.Manifest{ID: "r", Path: "requirements.txt", Kind: model.ManifestKindManifest, Extractor: "python/requirements", Root: root}
	c, err := hygiene.New(plugin.MapConfig(nil))
	require.NoError(t, err)

	var info plugin.ControlInfo
	for _, i := range c.(*hygiene.Control).Controls() {
		if i.ID == hygiene.IDNonRegistry {
			info = i
		}
	}
	var got [][2]string
	for _, m := range []*model.Manifest{lock, req} {
		for _, f := range plugintest.TestControl(t, c, m, nil) {
			got = append(got, [2]string{string(f.Subject.Kind) + " " + f.Title, f.ID})
			assert.Equal(t, info.Family, f.Family, f.Title)
			assert.Equal(t, info.Severity, f.Severity, f.Title)
			assert.Equal(t, info.Description, f.Description, f.Title)
		}
	}
	assert.ElementsMatch(t, [][2]string{
		{"package ssh comes from git+ssh://git@github.com/a/ssh.git#abc", "f-b5e1cd5c9baafb34"},
		{"package web comes from git+https://github.com/a/web.git#abc", "f-2b4ed4935397c4a1"},
		// The id of a lockfile finding hashes the source as the lockfile
		// holds it, so it keeps its id. Only the title loses the token.
		{"package tok comes from git+https://github.com/a/tok.git#abc", "f-b0c4478f4f3aa015"},
		{"file ssh comes from git+ssh://git@github.com/a/ssh.git#abc", "f-dbd431335ebd7e12"},
		{"file web comes from https://h.example/a/web-1.0.0.tgz", "f-027bd13b00b66224"},
		{"file ssh @ git+ssh://git@github.com/a/ssh.git@abc comes from ssh @ git+ssh://git@github.com/a/ssh.git@abc", "f-f16dba07f896f9ad"},
		{"file web @ https://h.example/web-1.0.0-py3-none-any.whl comes from web @ https://h.example/web-1.0.0-py3-none-any.whl", "f-3779ed323a360581"},
	}, got)
}
