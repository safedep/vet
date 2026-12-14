package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/endpoint/inventory"
	"github.com/safedep/vet/v2/internal/plugins/extractors"
	"github.com/safedep/vet/v2/internal/plugins/sources/endpoint"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// manifestsOf returns the manifest kinds of each path, and the raw names of
// the packages of each path, of a scan.
func manifestsOf(t *testing.T, res *Result) (kinds map[string][]model.ManifestKind, pkgs map[string][]string) {
	t.Helper()
	kinds, pkgs = map[string][]model.ManifestKind{}, map[string][]string{}
	for m, err := range res.Scan.Manifests(context.Background()) {
		require.NoError(t, err)
		kinds[m.Path] = append(kinds[m.Path], m.Kind)
		for _, p := range m.Packages {
			pkgs[m.Path] = append(pkgs[m.Path], p.ID.RawName())
		}
	}
	return kinds, pkgs
}

// TestEndpointReadsNoPackageOfAControlOnlyFile runs only the extractors whose
// controls read the file itself on a ControlOnly file. The hidden-code
// extractor still reads the package.json, and no package extractor does.
func TestEndpointReadsNoPackageOfAControlOnlyFile(t *testing.T) {
	f := newFixture(t)
	o := f.options(t, project(t), nil)
	pkg := func(dep string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(`{"name": "app", "version": "1.0.0", "scripts": {"test": "node setup.js"}, "dependencies": {"` + dep + `": "1.3.0"}}`)}
	}
	o.Source = artifactSource{plugin.Artifact{
		Kind: plugin.ArtifactEndpoint, Key: "endpoint:test", Label: "endpoint test", Path: "/",
		Root: fstest.MapFS{
			"proj/package.json":  pkg("left-pad"),
			"proj/setup.js":      {Data: []byte("console.log('setup')\n")},
			"cache/package.json": pkg("evil"),
			"cache/setup.js":     {Data: []byte("console.log('setup')\n")},
		},
		Include:     []string{"cache/package.json", "proj/package.json"},
		ControlOnly: []string{"cache/package.json"},
	}}
	kinds, pkgs := manifestsOf(t, runScan(t, o))
	assert.Equal(t, map[string][]string{"/proj/package.json": {"left-pad"}}, pkgs)
	assert.ElementsMatch(t, []model.ManifestKind{model.ManifestKindFile, model.ManifestKindManifest}, kinds["/proj/package.json"])
	assert.Equal(t, []model.ManifestKind{model.ManifestKindFile}, kinds["/cache/package.json"], "the hidden-code extractor reads the file")
}

// TestEndpointAuditPackages runs the endpoint source and the engine on a
// home folder, and checks the packages of the report.
func TestEndpointAuditPackages(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		env      map[string]string
		projects string
		packages model.Packages
		want     map[string][]string
	}{
		{
			name: "a lockfile above the git root locks no manifest of the repository",
			files: map[string]string{
				"Cargo.lock":                  "version = 3\n",
				"code/repo/.git/HEAD":         "ref: refs/heads/main\n",
				"code/repo/Cargo.toml":        "[package]\nname = \"repo\"\n\n[dependencies]\nitoa = \"=1.0.9\"\n",
				"code/ws/.git/HEAD":           "ref: refs/heads/main\n",
				"code/ws/Cargo.lock":          "version = 3\n",
				"code/ws/crates/a/Cargo.toml": "[package]\nname = \"a\"\n\n[dependencies]\nryu = \"=1.0.15\"\n",
			},
			projects: "code",
			packages: model.PackagesAll,
			want:     map[string][]string{"code/repo/Cargo.toml": {"itoa"}},
		},
		{
			name: "a package.json in a package cache gives no package",
			files: map[string]string{
				"go/pkg/mod/example.org/demo@v1.2.0/web/package.json": `{"name": "web", "version": "1.0.0", "dependencies": {"evil": "1.0.0"}}`,
				"code/app/package.json":                               `{"name": "app", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}}`,
			},
			projects: ".",
			packages: model.PackagesAll,
			want:     map[string][]string{"code/app/package.json": {"left-pad"}},
		},
		{
			name: "with no package selection a package.json gives no package",
			files: map[string]string{
				"code/app/package.json": `{"name": "app", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}}`,
			},
			projects: "code",
			want:     map[string][]string{},
		},
		{
			name: "the module cache of GOPATH gives no package",
			files: map[string]string{
				"workspace/.go/pkg/mod/example.org/dep@v1.0.0/go.mod":           "module example.org/dep\n\ngo 1.22\n\nrequire example.org/leak v1.0.0\n",
				"workspace/.go/pkg/mod/example.org/dep@v1.0.0/web/package.json": `{"name": "web", "version": "1.0.0", "dependencies": {"evil": "1.0.0"}}`,
				"workspace/app/go.mod": "module example.org/app\n\ngo 1.22\n\nrequire example.org/kept v1.0.0\n",
			},
			env:      map[string]string{"GOPATH": "workspace/.go"},
			projects: "workspace",
			packages: model.PackagesAll,
			want:     map[string][]string{"workspace/app/go.mod": {"example.org/kept"}},
		},
		{
			name: "the module cache of GOMODCACHE gives no package",
			files: map[string]string{
				"workspace/modcache/example.org/dep@v1.0.0/go.mod": "module example.org/dep\n\ngo 1.22\n\nrequire example.org/leak v1.0.0\n",
				"workspace/app/go.mod":                             "module example.org/app\n\ngo 1.22\n\nrequire example.org/kept v1.0.0\n",
			},
			env:      map[string]string{"GOMODCACHE": "workspace/modcache", "GOPATH": "workspace/.go"},
			projects: "workspace",
			packages: model.PackagesAll,
			want:     map[string][]string{"workspace/app/go.mod": {"example.org/kept"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			for name, data := range tc.files {
				p := filepath.Join(home, filepath.FromSlash(name))
				require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
				require.NoError(t, os.WriteFile(p, []byte(data), 0o600))
			}
			src := endpoint.New(endpoint.Options{
				Projects: []string{filepath.Join(home, tc.projects)}, Packages: tc.packages, NoMachinePackages: true,
			}, endpoint.System{
				Hostname: func() (string, error) { return "test", nil },
				Home:     func() (string, error) { return home, nil },
				Getenv: func(name string) string {
					if v, ok := tc.env[name]; ok {
						return filepath.Join(home, filepath.FromSlash(v))
					}
					return ""
				},
				Scanners: func() ([]inventory.Scanner, error) { return nil, nil },
				User:     func(string) *report.InventoryUser { return nil },
			})
			f := newFixture(t)
			o := f.options(t, project(t), nil)
			o.Source = src
			o.Extractors = func(plugin.ArtifactKind) ([]plugin.Extractor, error) {
				return extractors.For(endpointSelection(tc.packages))
			}
			_, pkgs := manifestsOf(t, runScan(t, o))
			got := map[string][]string{}
			for p, names := range pkgs {
				rel, err := filepath.Rel(home, filepath.FromSlash(p))
				require.NoError(t, err)
				got[filepath.ToSlash(rel)] = names
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// endpointSelection returns the package selection of the extractors of an
// endpoint, as the runner sets it.
func endpointSelection(p model.Packages) model.Packages {
	if p == "" {
		return model.PackagesDeclared
	}
	return p
}
