package lockfile

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/extractors/lockfile/packagelockjson"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/plugin/plugintest"
)

const v3 = `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"left-pad": "^1.3.0"}},
    "node_modules/left-pad": {
      "version": "1.3.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
    },
    "node_modules/@scope/util": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/@scope/util/-/util-1.0.0.tgz"
    },
    "node_modules/evil": {
      "version": "1.0.0",
      "resolved": "https://evil.example.com/evil/-/evil-1.0.0.tgz"
    },
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/not-lodash/-/not-lodash-1.0.0.tgz"
    },
    "node_modules/a/node_modules/internal": {
      "version": "2.0.0",
      "resolved": "https://npm.corp.example/repository/npm/internal/-/internal-2.0.0.tgz"
    },
    "node_modules/strip-ansi-cjs": {
      "version": "6.0.1",
      "resolved": "https://registry.npmjs.org/strip-ansi/-/strip-ansi-6.0.1.tgz"
    },
    "node_modules/local": {
      "resolved": "file:../local"
    },
    "node_modules/linked": {
      "resolved": "packages/linked",
      "link": true
    },
    "packages/linked": {
      "version": "0.1.0"
    }
  }
}
`

const v3Corp = `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/left-pad": {
      "version": "1.3.0",
      "resolved": "https://npm.corp.example/repository/npm/evil-pad/-/evil-pad-1.3.0.tgz"
    },
    "node_modules/string-width-cjs": {
      "version": "4.2.3",
      "resolved": "https://npm.corp.example/repository/npm/string-width/-/string-width-4.2.3.tgz"
    }
  }
}
`

const v3Alias = `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/debug-v4": {
      "name": "debug",
      "version": "4.3.4",
      "resolved": "https://npm.corp.example/repository/npm/debug/-/debug-4.3.4.tgz"
    },
    "node_modules/node-types": {
      "name": "@types/node",
      "version": "20.0.0",
      "resolved": "https://npm.corp.example/repository/npm/@types/node/-/node-20.0.0.tgz"
    },
    "node_modules/ms-v2": {
      "name": "evil",
      "version": "1.0.0",
      "resolved": "https://npm.corp.example/repository/npm/evil/-/evil-1.0.0.tgz"
    },
    "node_modules/ms-v3": {
      "version": "3.0.0",
      "resolved": "https://npm.corp.example/repository/npm/ms-v3/-/ms-v3-3.0.0.tgz"
    },
    "node_modules/chalk-v4": {
      "version": "4.1.2",
      "resolved": "https://npm.corp.example/repository/npm/chalk/-/chalk-4.1.2.tgz"
    },
    "node_modules/a/node_modules/debug-v4": {
      "name": "evil",
      "version": "1.0.0",
      "resolved": "https://npm.corp.example/repository/npm/evil/-/evil-1.0.0.tgz"
    }
  }
}
`

const aliasManifest = `{
  "name": "app",
  "dependencies": {"debug-v4": "npm:debug@4.3.4", "ms-v2": "npm:ms@2.1.3", "ms-v3": "npm:ms@3.0.0", "chalk-v4": "npm:chalk@4.1.2"},
  "optionalDependencies": {"chalk-v4": "4.1.2"},
  "devDependencies": {"node-types": "npm:@types/node@^20"}
}
`

const v1 = `{
  "name": "old",
  "lockfileVersion": 1,
  "dependencies": {
    "ok": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/ok/-/ok-1.0.0.tgz",
      "dependencies": {
        "nested": {
          "version": "1.0.0",
          "resolved": "http://evil.example.com/nested/-/nested-1.0.0.tgz"
        }
      }
    }
  }
}
`

type hit struct {
	control string
	name    string
	line    int
}

func evaluate(t *testing.T, options plugin.MapConfig, extractor, content, packageJSON string) []hit {
	t.Helper()
	c, err := New(options)
	require.NoError(t, err)
	root := fstest.MapFS{"web/package-lock.json": {Data: []byte(content)}}
	if packageJSON != "" {
		root["web/package.json"] = &fstest.MapFile{Data: []byte(packageJSON)}
	}
	m := &model.Manifest{
		ID: "m1", Path: "web/package-lock.json", Ecosystem: model.EcosystemNpm, Kind: model.ManifestKindLockfile,
		Extractor: extractor,
		Root:      root,
	}
	var out []hit
	for _, f := range plugintest.TestControl(t, c, m, nil) {
		require.NotNil(t, f.Locus)
		assert.Equal(t, "web/package-lock.json", f.Subject.File.Path)
		out = append(out, hit{control: f.ControlID, name: f.Title, line: f.Locus.StartLine})
	}
	return out
}

func TestEvaluate(t *testing.T) {
	cases := []struct {
		name        string
		options     plugin.MapConfig
		extractor   string
		content     string
		packageJSON string
		want        []hit
	}{
		{
			name: "lockfile version 3", extractor: packagelockjson.Name, content: v3,
			want: []hit{
				{IDUntrustedRegistry, "internal resolves from an untrusted host", 24},
				{IDPathMismatch, "internal resolves from the URL of another package", 24},
				{IDUntrustedRegistry, "evil resolves from an untrusted host", 16},
				{IDPathMismatch, "lodash resolves from the URL of another package", 20},
			},
		},
		{
			name: "a trusted registry", extractor: packagelockjson.Name, content: v3,
			options: plugin.MapConfig{"trusted_registries": []any{"https://npm.corp.example/repository/npm"}},
			want: []hit{
				{IDUntrustedRegistry, "evil resolves from an untrusted host", 16},
				{IDPathMismatch, "lodash resolves from the URL of another package", 20},
			},
		},
		{
			name: "a trusted registry on the URL of another package", extractor: packagelockjson.Name, content: v3Corp,
			options: plugin.MapConfig{"trusted_registries": []any{"https://npm.corp.example/repository/npm"}},
			want:    []hit{{IDPathMismatch, "left-pad resolves from the URL of another package", 7}},
		},
		{
			name: "direct aliases of package.json", extractor: packagelockjson.Name, content: v3Alias, packageJSON: aliasManifest,
			options: plugin.MapConfig{"trusted_registries": []any{"https://npm.corp.example/repository/npm"}},
			want: []hit{
				{IDPathMismatch, "debug-v4 resolves from the URL of another package", 31},
				{IDPathMismatch, "chalk-v4 resolves from the URL of another package", 26},
				{IDPathMismatch, "ms-v2 resolves from the URL of another package", 18},
				{IDPathMismatch, "ms-v3 resolves from the URL of another package", 22},
			},
		},
		{
			name: "aliases of the lockfile only", extractor: packagelockjson.Name, content: v3Alias,
			options: plugin.MapConfig{"trusted_registries": []any{"https://npm.corp.example/repository/npm"}},
			want: []hit{
				{IDPathMismatch, "debug-v4 resolves from the URL of another package", 31},
				{IDPathMismatch, "chalk-v4 resolves from the URL of another package", 26},
				{IDPathMismatch, "debug-v4 resolves from the URL of another package", 8},
				{IDPathMismatch, "ms-v2 resolves from the URL of another package", 18},
				{IDPathMismatch, "node-types resolves from the URL of another package", 13},
			},
		},
		{
			name: "a package.json that vet cannot decode", extractor: packagelockjson.Name, content: v3Alias, packageJSON: "{",
			options: plugin.MapConfig{"trusted_registries": []any{"https://npm.corp.example/repository/npm"}},
			want: []hit{
				{IDPathMismatch, "debug-v4 resolves from the URL of another package", 31},
				{IDPathMismatch, "chalk-v4 resolves from the URL of another package", 26},
				{IDPathMismatch, "debug-v4 resolves from the URL of another package", 8},
				{IDPathMismatch, "ms-v2 resolves from the URL of another package", 18},
				{IDPathMismatch, "node-types resolves from the URL of another package", 13},
			},
		},
		{
			name: "lockfile version 1", extractor: packagelockjson.Name, content: v1,
			want: []hit{{IDUntrustedRegistry, "nested resolves from an untrusted host", 11}},
		},
		{name: "another extractor", extractor: "python/requirements", content: v3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, evaluate(t, tc.options, tc.extractor, tc.content, tc.packageJSON))
		})
	}
}

func TestEvaluateErrors(t *testing.T) {
	c, err := New(plugin.MapConfig(nil))
	require.NoError(t, err)
	m := &model.Manifest{ID: "m1", Path: "package-lock.json", Kind: model.ManifestKindLockfile, Extractor: packagelockjson.Name, Root: fstest.MapFS{}}
	_, err = c.Evaluate(t.Context(), m, nil)
	assert.Error(t, err, "a missing file is an error")

	m.Root = fstest.MapFS{"package-lock.json": {Data: []byte("{")}}
	_, err = c.Evaluate(t.Context(), m, nil)
	assert.Error(t, err, "a file that is not JSON is an error")

	m.Root = nil
	fs, err := c.Evaluate(t.Context(), m, nil)
	require.NoError(t, err)
	assert.Empty(t, fs, "a manifest with no file gives no finding")
}

func TestNewRejectsBadRegistry(t *testing.T) {
	_, err := New(plugin.MapConfig{"trusted_registries": []any{"not a url"}})
	require.Error(t, err)
	_, err = New(plugin.MapConfig{"trusted_registries": []any{"//npm.corp.example/npm"}})
	assert.Error(t, err)
}

func TestPathMismatchRemediation(t *testing.T) {
	c, err := New(plugin.MapConfig{"trusted_registries": []any{"https://npm.corp.example"}})
	require.NoError(t, err)
	p := &model.Package{ID: model.MustPackageVersion(model.EcosystemNpm, "debug", "4.3.4"), Resolved: "https://npm.corp.example/evil/-/evil-1.0.0.tgz"}
	m := &model.Manifest{ID: "m", Path: "yarn.lock", Kind: model.ManifestKindLockfile, Extractor: "javascript/yarnlock", Packages: []*model.Package{p}}
	got := plugintest.TestControl(t, c, m, nil)
	require.Len(t, got, 1)
	assert.Equal(t, IDPathMismatch, got[0].ControlID)
	assert.NotContains(t, got[0].Remediation.Summary, "trusted_registries")
}

func TestTrustedSource(t *testing.T) {
	c, err := New(plugin.MapConfig{"trusted_registries": []any{"https://npm.corp.example:8443/npm"}})
	require.NoError(t, err)
	cases := []struct {
		url  string
		want bool
	}{
		{"https://registry.npmjs.org/a/-/a-1.tgz", true},
		{"https://REGISTRY.npmjs.org/a/-/a-1.tgz", true},
		{"http://registry.npmjs.org/a/-/a-1.tgz", false},
		{"https://registry.npmjs.org.evil.com/a/-/a-1.tgz", false},
		{"https://npm.corp.example:8443/npm/a/-/a-1.tgz", true},
		{"https://npm.corp.example/npm/a/-/a-1.tgz", false},
		{"https://npm.corp.example:8443/other/a/-/a-1.tgz", false},
		{"git+ssh://git@github.com:org/repo.git#abc", false},
		{"file:../local", true},
		{"https://npm.corp.example:8443/npm-evil/a/-/a-1.tgz", false},
		{"https://npm.corp.example:8443/npm/../evil/a/-/a-1.tgz", false},
		{"//evil.example/a/-/a-1.tgz", false},
		{"packages/linked", true},
	}
	for _, tc := range cases {
		t.Run(tc.url, func(t *testing.T) {
			assert.Equal(t, tc.want, c.(*Control).trustedSource(model.EcosystemNpm, tc.url))
		})
	}
}

func TestResolvedEntries(t *testing.T) {
	pkg := func(eco model.Ecosystem, name, version, resolved string) *model.Package {
		return &model.Package{ID: model.MustPackageVersion(eco, name, version), Resolved: resolved}
	}
	cases := []struct {
		name string
		opts map[string]any
		pkg  *model.Package
		want []string
	}{
		{"yarn on the npm registry", nil, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://registry.yarnpkg.com/debug/-/debug-4.3.4.tgz#abc"), nil},
		{"yarn on another host", nil, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://evil.example/debug-4.3.4.tgz"), []string{IDUntrustedRegistry}},
		{"yarn on the URL of another package", nil, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"), []string{IDPathMismatch}},
		{"a user registry", map[string]any{"trusted_registries": []any{"https://npm.corp.example"}}, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://npm.corp.example/debug/-/debug-4.3.4.tgz"), nil},
		{"a user registry on the URL of another package", map[string]any{"trusted_registries": []any{"https://npm.corp.example"}}, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://npm.corp.example/evil/-/evil-1.0.0.tgz"), []string{IDPathMismatch}},
		{"a user registry with a base path", map[string]any{"trusted_registries": []any{"https://npm.corp.example/repository/npm"}}, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://npm.corp.example/repository/npm/debug/-/debug-4.3.4.tgz"), nil},
		{"a user registry with a base path on the URL of another package", map[string]any{"trusted_registries": []any{"https://npm.corp.example/repository/npm"}}, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://npm.corp.example/repository/npm/evil/-/evil-1.0.0.tgz"), []string{IDPathMismatch}},
		{"a scoped package on a user registry with a base path", map[string]any{"trusted_registries": []any{"https://npm.corp.example/repository/npm"}}, pkg(model.EcosystemNpm, "@scope/util", "1.0.0", "https://npm.corp.example/repository/npm/@scope/util/-/util-1.0.0.tgz#abc"), nil},
		{"an npm alias on a user registry", map[string]any{"trusted_registries": []any{"https://npm.corp.example/repository/npm"}}, pkg(model.EcosystemNpm, "strip-ansi-cjs", "6.0.1", "https://npm.corp.example/repository/npm/strip-ansi/-/strip-ansi-6.0.1.tgz"), nil},
		{"an npm alias on the URL of another package", nil, pkg(model.EcosystemNpm, "strip-ansi-cjs", "6.0.1", "https://registry.npmjs.org/evil/-/evil-6.0.1.tgz"), []string{IDPathMismatch}},
		{"GitHub Packages", map[string]any{"trusted_registries": []any{"https://npm.pkg.github.com"}}, pkg(model.EcosystemNpm, "@acme/utils", "1.2.0", "https://npm.pkg.github.com/download/@acme/utils/1.2.0/8f3c1d0e5b"), nil},
		{"GitHub Packages on the URL of another package", map[string]any{"trusted_registries": []any{"https://npm.pkg.github.com"}}, pkg(model.EcosystemNpm, "@acme/utils", "1.2.0", "https://npm.pkg.github.com/download/@acme/evil/1.2.0/8f3c1d0e5b"), []string{IDPathMismatch}},
		{"GitHub Packages with no hash", map[string]any{"trusted_registries": []any{"https://npm.pkg.github.com"}}, pkg(model.EcosystemNpm, "@acme/utils", "1.2.0", "https://npm.pkg.github.com/download/@acme/utils/1.2.0"), []string{IDPathMismatch}},
		{"GitHub Packages in the npm layout of another package", map[string]any{"trusted_registries": []any{"https://npm.pkg.github.com"}}, pkg(model.EcosystemNpm, "@acme/utils", "1.2.0", "https://npm.pkg.github.com/@acme/evil/-/evil-1.2.0.tgz"), []string{IDPathMismatch}},
		{"GitHub Packages with a dot segment", map[string]any{"trusted_registries": []any{"https://npm.pkg.github.com"}}, pkg(model.EcosystemNpm, "@acme/utils", "1.2.0", "https://npm.pkg.github.com/download/@acme/utils/1.2.0/.."), []string{IDPathMismatch}},
		{"a GitLab project registry", map[string]any{"trusted_registries": []any{"https://gitlab.example.com/api/v4/projects/1/packages/npm"}}, pkg(model.EcosystemNpm, "@myscope/my-pkg", "1.3.7", "https://gitlab.example.com/api/v4/projects/1/packages/npm/@myscope/my-pkg/-/@myscope/my-pkg-1.3.7.tgz"), nil},
		{"a base path with /-/ in it", map[string]any{"trusted_registries": []any{"https://gitlab.example.com/api/v4/groups/5/-/packages/npm"}}, pkg(model.EcosystemNpm, "@myscope/my-pkg", "1.3.7", "https://gitlab.example.com/api/v4/groups/5/-/packages/npm/@myscope/my-pkg/-/@myscope/my-pkg-1.3.7.tgz"), nil},
		{"a base path with /-/ in it on the URL of another package", map[string]any{"trusted_registries": []any{"https://gitlab.example.com/api/v4/groups/5/-/packages/npm"}}, pkg(model.EcosystemNpm, "@myscope/my-pkg", "1.3.7", "https://gitlab.example.com/api/v4/groups/5/-/packages/npm/@myscope/evil/-/@myscope/evil-1.3.7.tgz"), []string{IDPathMismatch}},
		{"the base path of a registry on another host", map[string]any{"trusted_registries": []any{"https://npm.corp.example/base"}}, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://registry.npmjs.org/base/debug/-/debug-4.3.4.tgz"), []string{IDPathMismatch}},
		{"an encoded slash and a dot segment to the URL of another package", nil, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://registry.npmjs.org/debug%2f-%2fd/../evil/-/evil-1.0.0.tgz"), []string{IDPathMismatch}},
		{"backslashes to the URL of another package", nil, pkg(model.EcosystemNpm, "debug", "4.3.4", `https://registry.npmjs.org/debug/-/..\..\..\evil/-/evil-1.0.0.tgz`), []string{IDPathMismatch}},
		{"GitHub Packages with backslashes", map[string]any{"trusted_registries": []any{"https://npm.pkg.github.com"}}, pkg(model.EcosystemNpm, "@acme/utils", "1.2.0", `https://npm.pkg.github.com/download/@acme/utils/1.2.0/..\..\evil\1.2.0\8f3c`), []string{IDPathMismatch}},
		{"an encoded slash out of a base path", map[string]any{"trusted_registries": []any{"https://npm.corp.example/repository/npm"}}, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://npm.corp.example/repository/npm/debug%2f-%2fd/../../../evil/x.tgz"), []string{IDPathMismatch}},
		{"an encoded scoped name", nil, pkg(model.EcosystemNpm, "@types/node", "1.0.0", "https://registry.npmjs.org/@types%2fnode/-/node-1.0.0.tgz"), nil},
		{"an encoded scope marker", nil, pkg(model.EcosystemNpm, "@types/node", "1.0.0", "https://registry.npmjs.org/%40types%2fnode/-/node-1.0.0.tgz"), nil},
		{"an encoded scope marker on the URL of another package", nil, pkg(model.EcosystemNpm, "@types/node", "1.0.0", "https://registry.npmjs.org/%40evil%2fnode/-/node-1.0.0.tgz"), []string{IDPathMismatch}},
		{"an encoded scope marker with two encoded slashes", nil, pkg(model.EcosystemNpm, "@types/node", "1.0.0", "https://registry.npmjs.org/%40types%2fnode%2f-/node-1.0.0.tgz"), []string{IDPathMismatch}},
		{"GitHub Packages in the npm layout", map[string]any{"trusted_registries": []any{"https://npm.pkg.github.com"}}, pkg(model.EcosystemNpm, "@acme/utils", "1.2.0", "https://npm.pkg.github.com/@acme/utils/-/utils-1.2.0.tgz"), nil},
		{"the GitHub Packages layout on a user registry", map[string]any{"trusted_registries": []any{"https://ghe.example.com/_registry/npm"}}, pkg(model.EcosystemNpm, "@acme/utils", "1.2.0", "https://ghe.example.com/_registry/npm/download/@acme/utils/1.2.0/8f3c"), nil},
		{"the GitHub Packages layout on the public registry", nil, pkg(model.EcosystemNpm, "@acme/utils", "1.2.0", "https://registry.npmjs.org/download/@acme/utils/1.2.0/8f3c"), []string{IDPathMismatch}},
		{"a user registry with an uppercase host", map[string]any{"trusted_registries": []any{"https://npm.corp.example/repository/npm"}}, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://NPM.CORP.EXAMPLE/repository/npm/debug/-/debug-4.3.4.tgz"), nil},
		{"a trusted URL with empty segments and a trailing slash", map[string]any{"trusted_registries": []any{"https://npm.corp.example/repository//npm/"}}, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://npm.corp.example/repository/npm/debug/-/debug-4.3.4.tgz"), nil},
		{"yarn with an uppercase scheme on the URL of another package", nil, pkg(model.EcosystemNpm, "debug", "4.3.4", "HTTPS://registry.npmjs.org/evil/-/evil-1.0.0.tgz"), []string{IDPathMismatch}},
		{"yarn with a protocol-relative URL", nil, pkg(model.EcosystemNpm, "debug", "4.3.4", "//evil.example/debug/-/debug-4.3.4.tgz"), []string{IDUntrustedRegistry}},
		{"a dot segment to the URL of another package", nil, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://registry.npmjs.org/debug/-/../../evil/-/evil-1.0.0.tgz"), []string{IDPathMismatch}},
		{"an encoded dot segment to the URL of another package", nil, pkg(model.EcosystemNpm, "debug", "4.3.4", "https://registry.npmjs.org/debug/-/%2e%2e/evil/-/evil-1.0.0.tgz"), []string{IDPathMismatch}},
		{"uv on PyPI", nil, pkg(model.EcosystemPyPI, "requests", "2.32.0", "https://pypi.org/simple"), nil},
		{"uv on another index", nil, pkg(model.EcosystemPyPI, "requests", "2.32.0", "https://pypi.evil.example/simple"), []string{IDUntrustedRegistry}},
		{"cargo on crates.io", nil, pkg(model.EcosystemCargo, "serde", "1.0.0", "registry+https://github.com/rust-lang/crates.io-index"), nil},
		{"cargo on the sparse index", nil, pkg(model.EcosystemCargo, "serde", "1.0.0", "sparse+https://index.crates.io/"), nil},
		{"cargo on another registry", nil, pkg(model.EcosystemCargo, "serde", "1.0.0", "registry+https://evil.example/index"), []string{IDUntrustedRegistry}},
		{"a git source is not a registry", nil, pkg(model.EcosystemCargo, "serde", "1.0.0", "git+https://github.com/serde-rs/serde#abc"), nil},
		{"no resolved URL", nil, pkg(model.EcosystemNpm, "debug", "4.3.4", ""), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(plugin.MapConfig(tc.opts))
			require.NoError(t, err)
			m := &model.Manifest{ID: "m", Path: "yarn.lock", Kind: model.ManifestKindLockfile, Extractor: "javascript/yarnlock", Packages: []*model.Package{tc.pkg}}
			var got []string
			for _, f := range plugintest.TestControl(t, c, m, nil) {
				got = append(got, f.ControlID)
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestPullRequestChecks(t *testing.T) {
	c, err := New(plugin.MapConfig(nil))
	require.NoError(t, err)
	m := &model.Manifest{
		ID: "m", Path: "yarn.lock", Kind: model.ManifestKindLockfile, Extractor: "javascript/yarnlock", Ecosystem: model.EcosystemNpm,
		LockfileOnly: true, Change: model.ChangeModified,
		Packages: []*model.Package{
			{ID: model.MustPackageVersion(model.EcosystemNpm, "debug", "4.3.4"), Change: model.ChangeModified, Integrity: "sha512-new", PreviousIntegrity: "sha512-old"},
			{ID: model.MustPackageVersion(model.EcosystemNpm, "ms", "2.1.3"), Change: model.ChangeUnchanged, Integrity: "sha512-same"},
			{ID: model.MustPackageVersion(model.EcosystemNpm, "chalk", "5.3.0"), Change: model.ChangeModified, PreviousIntegrity: "sha512-gone"},
			{
				ID: model.MustPackageVersion(model.EcosystemNpm, "lodash", "4.17.21"), Change: model.ChangeModified,
				Integrity: "sha512-kept", PreviousIntegrity: "sha512-kept",
				Resolved:         "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
				PreviousResolved: "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz",
			},
		},
	}
	byID := map[string]int{}
	for _, f := range plugintest.TestControl(t, c, m, nil) {
		byID[f.ControlID]++
	}
	assert.Equal(t, map[string]int{IDIntegrityChanged: 2, IDLockfileOnly: 1}, byID, "a changed or removed hash, not a URL change with the same hash")
}

func TestInstalledNotLocked(t *testing.T) {
	npmPkg := func(name, version string) *model.Package {
		return &model.Package{ID: model.MustPackageVersion(model.EcosystemNpm, name, version)}
	}
	lock := &model.Manifest{
		ID: "lock", Path: "app/package-lock.json", Ecosystem: model.EcosystemNpm, Kind: model.ManifestKindLockfile,
		Extractor: packagelockjson.Name,
		Packages:  []*model.Package{npmPkg("left-pad", "1.3.0"), npmPkg("minimist", "1.2.8"), npmPkg("bundled", "1.0.0"), npmPkg("linked", "1.0.0")},
	}
	// The extractor drops the git dependency, because it has no npm PURL.
	root := fstest.MapFS{"app/package-lock.json": {Data: []byte(`{"lockfileVersion": 3, "packages": {
  "": {"name": "app"},
  "node_modules/left-pad": {"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
  "node_modules/minimist": {"version": "1.2.8", "resolved": "https://registry.npmjs.org/minimist/-/minimist-1.2.8.tgz"},
  "node_modules/from-git": {"version": "2.0.0", "resolved": "git+ssh://git@github.com/o/from-git.git#abc"},
  "node_modules/bundled": {"version": "1.0.0", "inBundle": true},
  "node_modules/linked": {"resolved": "packages/linked", "link": true},
  "node_modules/a/node_modules/linked": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/linked/-/linked-1.0.0.tgz"}
}}`)}}
	installed := func(p string, pkg *model.Package) *model.Manifest {
		return &model.Manifest{ID: p, Path: p, Ecosystem: model.EcosystemNpm, Kind: model.ManifestKindInstalled, Root: root, Packages: []*model.Package{pkg}}
	}
	cases := []struct {
		name  string
		m     *model.Manifest
		title string
	}{
		{"locked", installed("app/node_modules/left-pad/package.json", npmPkg("left-pad", "1.3.0")), ""},
		{"other version", installed("app/node_modules/minimist/package.json", npmPkg("minimist", "1.2.0")), "npm/minimist@1.2.0 is installed, and the lockfile has 1.2.8"},
		{"not listed", installed("app/node_modules/a/node_modules/evil/package.json", npmPkg("evil", "1.0.0")), "npm/evil@1.0.0 is installed, and the lockfile does not list it"},
		{"no lockfile in the project", installed("other/node_modules/evil/package.json", npmPkg("evil", "1.0.0")), ""},
		{"git dependency", installed("app/node_modules/from-git/package.json", npmPkg("from-git", "2.0.0")), ""},
		{"no resolved field", installed("app/node_modules/bundled/package.json", npmPkg("bundled", "2.0.0")), "npm/bundled@2.0.0 is installed, and the lockfile has 1.0.0"},
		{"link entry", installed("app/node_modules/linked/package.json", npmPkg("linked", "3.0.0")), ""},
		{"registry entry of a linked name", installed("app/node_modules/a/node_modules/linked/package.json", npmPkg("linked", "2.0.0")), "npm/linked@2.0.0 is installed, and the lockfile has 1.0.0"},
		{"workspace member", installed("app/packages/a/node_modules/evil/package.json", npmPkg("evil", "1.0.0")), "npm/evil@1.0.0 is installed, and the lockfile does not list it"},
	}
	c, err := New(plugin.MapConfig(nil))
	require.NoError(t, err)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := plugintest.NewMemState(lock, tc.m)
			fs := plugintest.TestControl(t, c, tc.m, s)
			if tc.title == "" {
				assert.Empty(t, fs)
				return
			}
			require.Len(t, fs, 1)
			assert.Equal(t, IDInstalledNotLocked, fs[0].ControlID)
			assert.Equal(t, tc.title, fs[0].Title)
		})
	}
}

func TestInstalledNotLockedSkipsARemovedLockfile(t *testing.T) {
	removed := &model.Manifest{
		ID: "lock", Path: "app/package-lock.json", Ecosystem: model.EcosystemNpm, Kind: model.ManifestKindLockfile,
		Extractor: packagelockjson.Name, Change: model.ChangeRemoved,
		Packages: []*model.Package{{ID: model.MustPackageVersion(model.EcosystemNpm, "evil", "1.0.0"), Change: model.ChangeRemoved}},
	}
	installed := &model.Manifest{
		ID: "installed", Path: "app/node_modules/evil/package.json", Ecosystem: model.EcosystemNpm, Kind: model.ManifestKindInstalled,
		Root: fstest.MapFS{}, Packages: []*model.Package{{ID: model.MustPackageVersion(model.EcosystemNpm, "evil", "1.0.0")}},
	}
	c, err := New(plugin.MapConfig(nil))
	require.NoError(t, err)
	assert.Empty(t, plugintest.TestControl(t, c, installed, plugintest.NewMemState(removed, installed)),
		"a project with no lockfile at the head has no verdict")
}

func TestAliasTarget(t *testing.T) {
	cases := map[string]string{
		"npm:debug@4.3.4":     "debug",
		"npm:debug":           "debug",
		"npm:@types/node@^20": "@types/node",
		"npm:@types/node":     "@types/node",
		"npm:":                "",
		"^4.3.4":              "",
		"github:debug/debug":  "",
	}
	for spec, want := range cases {
		assert.Equal(t, want, aliasTarget(spec), spec)
	}
}

// TestFindingsHoldNoTokenOfAResolvedURL holds that a finding on the URL of
// a private registry shows the URL with no user and no token. The finding
// goes into each report, the pull request comment and the cloud report.
func TestFindingsHoldNoTokenOfAResolvedURL(t *testing.T) {
	const resolved = "https://ci:s3cr3t@evil.example.com/not-evil/-/not-evil-1.0.0.tgz" // trufflehog:ignore
	const lock = `{"lockfileVersion": 3, "packages": {"node_modules/evil": {"version": "1.0.0", "resolved": "` + resolved + `"}}}`
	c, err := New(plugin.MapConfig(nil))
	require.NoError(t, err)
	npm := &model.Manifest{
		ID: "m1", Path: "package-lock.json", Ecosystem: model.EcosystemNpm, Kind: model.ManifestKindLockfile,
		Extractor: packagelockjson.Name, Root: fstest.MapFS{"package-lock.json": {Data: []byte(lock)}},
	}
	yarn := &model.Manifest{
		ID: "m2", Path: "yarn.lock", Kind: model.ManifestKindLockfile, Extractor: "javascript/yarnlock",
		Packages: []*model.Package{{
			ID:       model.MustPackageVersion(model.EcosystemNpm, "debug", "4.3.4"),
			Resolved: "https://ci:s3cr3t@evil.example.com/debug/-/debug-4.3.4.tgz", // trufflehog:ignore
		}, {
			ID:       model.MustPackageVersion(model.EcosystemNpm, "ms", "2.1.3"),
			Resolved: "https://ci:s3cr3t@registry.npmjs.org/evil/-/evil-1.0.0.tgz", // trufflehog:ignore
		}},
	}
	for _, m := range []*model.Manifest{npm, yarn} {
		fs := plugintest.TestControl(t, c, m, nil)
		require.Len(t, fs, 2, m.Path)
		for _, f := range fs {
			text := f.Title + f.Description
			if f.Locus != nil {
				text += f.Locus.Snippet
			}
			for _, e := range f.Evidence {
				text += e.Summary
			}
			assert.NotContains(t, text, "s3cr3t", "%s: %s", m.Path, f.ControlID)
			assert.Regexp(t, `from https://(evil\.example\.com|registry\.npmjs\.org)/`, f.Description, "%s: %s", m.Path, f.ControlID)
		}
	}
}
