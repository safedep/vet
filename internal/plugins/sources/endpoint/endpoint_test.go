package endpoint

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/endpoint/inventory"
	"github.com/safedep/vet/v2/internal/endpoint/inventory/scanners"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/plugin/plugintest"
	"github.com/safedep/vet/v2/report"
)

func write(t *testing.T, path, data string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
}

// machineHome writes a home directory with one tool of each kind.
func machineHome(t *testing.T, skill string) string {
	t.Helper()
	home := t.TempDir()
	write(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers": {"db": {"command": "node", "args": ["db.js"], "env": {"DB_URL": "postgres://secret@host/db"}}}}`)
	write(t, filepath.Join(home, ".claude", "skills", skill, "SKILL.md"), "---\nname: "+skill+"\ndescription: A test skill.\n---\n")
	write(t, filepath.Join(home, ".vscode", "extensions", "extensions.json"), `[{"identifier": {"id": "ms-python.python"}, "version": "2023.20.0"}]`)
	write(t, filepath.Join(home, ".vscode", "tasks.json"), `{"version": "2.0.0", "tasks": []}`)
	write(t, filepath.Join(home, ".config", "Code", "User", "tasks.json"), `{"version": "2.0.0", "tasks": []}`)
	write(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "left-pad", "package.json"), `{"name": "left-pad", "version": "1.3.0"}`)
	write(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "@types", "node", "package.json"), `{"name": "@types/node", "version": "20.1.0"}`)
	return home
}

func fakeSystem(home string, others ...string) System {
	return System{
		Hostname:     func() (string, error) { return "Build-Host", nil },
		Home:         func() (string, error) { return home, nil },
		Homes:        func() ([]string, error) { return append([]string{home}, others...), nil },
		Privileged:   func() bool { return true },
		OS:           runtime.GOOS,
		Getenv:       func(string) string { return "" },
		machineRoots: func() []packageRoot { return nil },
		Scanners: func() ([]inventory.Scanner, error) {
			return scanners.Build([]string{scanners.KindAITool, scanners.KindAgentSkill, scanners.KindIDEExtension})
		},
		User: func(home string) *report.InventoryUser {
			return &report.InventoryUser{Name: filepath.Base(home), UID: "501"}
		},
	}
}

func artifactOf(t *testing.T, s *Source) plugin.Artifact {
	t.Helper()
	as := plugintest.TestSource(t, s)
	require.Len(t, as, 1)
	return as[0]
}

func inventoryItem(t *testing.T, a plugin.Artifact, name string) report.InventoryItem {
	t.Helper()
	for _, it := range a.Inventory {
		if it.Name == name {
			return it
		}
	}
	require.Failf(t, "no inventory item", "name %s", name)
	return report.InventoryItem{}
}

func TestAuditOneUser(t *testing.T) {
	home := machineHome(t, "review")
	a := artifactOf(t, New(Options{}, fakeSystem(home)))

	assert.Equal(t, plugin.ArtifactEndpoint, a.Kind)
	assert.Equal(t, "endpoint:build-host", a.Key)
	assert.Equal(t, []plugin.Home{{Path: home, User: &report.InventoryUser{Name: filepath.Base(home), UID: "501"}}}, a.Homes,
		"the inventory sync names the user of a package location from the homes")

	kinds := map[report.InventoryKind][]string{}
	for _, it := range a.Inventory {
		kinds[it.Kind] = append(kinds[it.Kind], it.Name)
		if it.MCPServer != nil {
			assert.NotContains(t, strings.Join(it.MCPServer.Args, " ")+it.MCPServer.Command, "secret", "a record holds no secret value")
		}
	}
	assert.Contains(t, kinds[report.InventoryMCPServer], "db")

	db := inventoryItem(t, a, "db")
	assert.Equal(t, report.InventoryTypeMCPServer, db.Type)
	assert.NotEmpty(t, db.Identity)
	assert.NotEmpty(t, db.Source)
	assert.Equal(t, &report.InventoryUser{Name: filepath.Base(home), UID: "501"}, db.User)
	require.NotNil(t, db.MCPServer)
	assert.Equal(t, "stdio", db.MCPServer.Transport)
	assert.Equal(t, []string{"db.js"}, db.MCPServer.Args)
	assert.Equal(t, []string{"DB_URL"}, db.MCPServer.EnvNames, "a record keeps the name of a variable, not its value")

	ext := inventoryItem(t, a, "ms-python.python")
	assert.Equal(t, report.InventoryTypeIDEExtension, ext.Type)
	require.NotNil(t, ext.Extension)
	assert.Equal(t, &report.InventoryExtension{IDE: "VS Code", Ecosystem: model.EcosystemVSCode, Package: "ms-python.python"}, ext.Extension)
	assert.Contains(t, kinds[report.InventorySkill], "review")
	assert.Contains(t, kinds[report.InventoryEditorPlugin], "ms-python.python")

	var ids []string
	for _, m := range a.Manifests {
		assert.Equal(t, model.ManifestKindEndpoint, m.Kind)
		for _, p := range m.Packages {
			ids = append(ids, p.ID.PURL())
		}
	}
	assert.Contains(t, ids, "pkg:vscode/ms-python.python@2023.20.0")
	assert.Contains(t, ids, "pkg:npm/left-pad@1.3.0")
	assert.Contains(t, ids, "pkg:npm/%40types/node@20.1.0")

	rel := func(p string) string {
		r, err := filepath.Rel(a.Path, p)
		require.NoError(t, err)
		return filepath.ToSlash(r)
	}
	assert.Contains(t, a.Include, rel(filepath.Join(home, ".vscode", "tasks.json")))
	assert.Contains(t, a.Include, rel(filepath.Join(home, ".config", "Code", "User", "tasks.json")))
	assert.Contains(t, a.Include, rel(filepath.Join(home, ".cursor", "mcp.json")))
	for _, f := range a.Include {
		_, err := os.Stat(filepath.Join(a.Path, filepath.FromSlash(f)))
		assert.NoError(t, err, "the source includes files that exist only")
	}
}

func TestAuditCodingAgents(t *testing.T) {
	t.Setenv("CODEX_HOME", "")
	home := t.TempDir()
	write(t, filepath.Join(home, ".codex", "config.toml"), "[mcp_servers.docs]\ncommand = \"npx\"\nargs = [\"-y\", \"docs-mcp\"]\n")
	a := artifactOf(t, New(Options{}, fakeSystem(home)))

	// A codex binary on PATH adds a CLI record of the same client, so the
	// test finds each record by its path.
	byPath := map[string]report.InventoryItem{}
	for _, it := range a.Inventory {
		if it.Client == "codex" {
			byPath[it.Path] = it
		}
	}
	agent, ok := byPath[filepath.Join(home, ".codex")]
	require.True(t, ok)
	assert.Equal(t, report.InventoryAITool, agent.Kind, "a coding agent is an ai-tool record")
	assert.Equal(t, "Codex", agent.Name)
	assert.Contains(t, agent.Details, "agent.installed")
	assert.Contains(t, agent.Details["agent.evidence"], "config")

	server, ok := byPath[filepath.Join(home, ".codex", "config.toml")]
	require.True(t, ok)
	assert.Equal(t, report.InventoryMCPServer, server.Kind)
	assert.Equal(t, "docs", server.Name)
	require.NotNil(t, server.MCPServer)
	assert.Equal(t, "npx", server.MCPServer.Command)
	assert.Equal(t, report.InventoryTypeCodingAgent, agent.Type)

	rel, err := filepath.Rel(a.Path, filepath.Join(home, ".codex", "config.toml"))
	require.NoError(t, err)
	assert.Contains(t, a.Include, filepath.ToSlash(rel), "the controls get the config file of the agent")
}

func TestAuditAllUsers(t *testing.T) {
	alice, bob := machineHome(t, "alice-skill"), machineHome(t, "bob-skill")
	sys := fakeSystem(alice, bob)
	// --all-users reads a machine-wide npm folder by its real path.
	global := realPath(t.TempDir())
	write(t, filepath.Join(global, "npm", "package.json"), `{"name": "npm", "version": "10.0.0"}`)
	sys.machineRoots = func() []packageRoot { return []packageRoot{{kind: npmGlobal, path: global}} }

	a := artifactOf(t, New(Options{AllUsers: true}, sys))
	owners := map[string]string{}
	for _, it := range a.Inventory {
		if it.Kind == report.InventorySkill {
			require.NotNil(t, it.User)
			owners[it.Name] = it.User.Name
		}
	}
	assert.Equal(t, map[string]string{"alice-skill": filepath.Base(alice), "bob-skill": filepath.Base(bob)}, owners,
		"each item names the user of its home directory")
	var roots []string
	for _, m := range a.Manifests {
		roots = append(roots, m.Path)
	}
	assert.Contains(t, roots, global, "--all-users reads the machine-wide global packages")

	sys.Privileged = func() bool { return false }
	for _, err := range New(Options{AllUsers: true}, sys).Artifacts(context.Background()) {
		assert.ErrorIs(t, err, ErrNeedsRoot)
	}
}

func TestOneUserReadsNoSystemRoot(t *testing.T) {
	sys := fakeSystem(machineHome(t, "s"))
	sys.machineRoots = func() []packageRoot {
		t.Error("an audit of one user reads no machine-wide directory")
		return nil
	}
	artifactOf(t, New(Options{}, sys))
}

func TestAuditProjects(t *testing.T) {
	home := machineHome(t, "review")
	code := filepath.Join(home, "code")
	for _, f := range []string{
		"api/next.config.mjs", "api/.vscode/tasks.json", "api/public/fonts/a.woff2", "api/.gitignore",
		"api/src/index.ts", "api/node_modules/x/postcss.config.js", "web/client/tailwind.config.js", "web/.git/hooks/pre-commit",
	} {
		write(t, filepath.Join(code, filepath.FromSlash(f)), "x")
	}
	a := artifactOf(t, New(Options{Projects: []string{code}}, fakeSystem(home)))
	var got []string
	prefix := under(t, a, code)
	for _, f := range a.Include {
		if rel, ok := strings.CutPrefix(f, prefix); ok {
			got = append(got, rel)
		}
	}
	assert.ElementsMatch(t, []string{
		"api/next.config.mjs", "api/.vscode/tasks.json", "api/public/fonts/a.woff2", "api/.gitignore", "web/client/tailwind.config.js",
	}, got, "the source files, node_modules and .git stay out")
}

func TestCheckProjects(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	write(t, file, "x")
	got, err := CheckProjects(dir, []string{dir})
	require.NoError(t, err)
	assert.Equal(t, []string{dir}, got)
	t.Chdir(dir)
	write(t, filepath.Join(dir, "code", "a"), "x")
	got, err = CheckProjects(dir, []string{"code"})
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join(dir, "code")}, got, "a relative folder becomes absolute")
	_, err = CheckProjects(dir, []string{filepath.Join(dir, "missing")})
	assert.ErrorContains(t, err, "--projects")
	_, err = CheckProjects(dir, []string{file})
	assert.ErrorContains(t, err, "not a folder")
	if runtime.GOOS == "windows" {
		_, err = CheckProjects(`Z:\Users\x`, []string{dir})
		assert.ErrorContains(t, err, "not on volume")
	}
}

func TestAuditRelativeProjects(t *testing.T) {
	home := machineHome(t, "review")
	write(t, filepath.Join(home, "code", "api", "next.config.mjs"), "x")
	t.Chdir(home)
	a := artifactOf(t, New(Options{Projects: []string{"code"}}, fakeSystem(home)))
	assert.Contains(t, a.Include, filepath.ToSlash(filepath.Join(home, "code", "api", "next.config.mjs"))[1:])
}

func TestAuditNPMEntryScripts(t *testing.T) {
	home := machineHome(t, "review")
	cli := filepath.Join(home, ".npm-global", "lib", "node_modules", "npm", "lib", "cli.js")
	write(t, cli, "module.exports = require('./npm')\n")
	a := artifactOf(t, New(Options{}, fakeSystem(home)))
	rel, err := filepath.Rel(a.Path, cli)
	require.NoError(t, err)
	assert.Contains(t, a.Include, filepath.ToSlash(rel))
}

func TestAuditProjectsLinks(t *testing.T) {
	home := machineHome(t, "review")
	code := filepath.Join(home, "code")
	write(t, filepath.Join(code, "api", "cfg", "tasks.json"), "x")
	require.NoError(t, os.Symlink("cfg", filepath.Join(code, "api", ".vscode")))
	require.NoError(t, os.Symlink("..", filepath.Join(code, "api", "cfg", ".claude")))
	write(t, filepath.Join(code, "target", "next.config.mjs"), "x")
	require.NoError(t, os.MkdirAll(filepath.Join(code, "target", ".git"), 0o700))
	a := artifactOf(t, New(Options{Projects: []string{code}}, fakeSystem(home)))
	prefix := under(t, a, code)
	var got []string
	for _, f := range a.Include {
		if rel, ok := strings.CutPrefix(f, prefix); ok {
			got = append(got, rel)
		}
	}
	assert.ElementsMatch(t, []string{"api/.vscode/tasks.json", "target/next.config.mjs"}, got,
		"a linked config folder is read once, and a repository named target is not skipped")
}

func TestAuditProjectsReadsEachNameOfALinkedFolder(t *testing.T) {
	home := machineHome(t, "review")
	code := filepath.Join(home, "code")
	write(t, filepath.Join(code, "api", "cfg", "tasks.json"), "x")
	require.NoError(t, os.Symlink("cfg", filepath.Join(code, "api", ".claude")))
	require.NoError(t, os.Symlink("cfg", filepath.Join(code, "api", ".vscode")))
	a := artifactOf(t, New(Options{Projects: []string{code}}, fakeSystem(home)))
	assert.Contains(t, a.Include, under(t, a, code)+"api/.vscode/tasks.json", ".claude comes first and must not hide .vscode")
}

func TestAuditProjectsCapCountsLinkedFolders(t *testing.T) {
	old := maxProjectFiles
	maxProjectFiles = 2
	t.Cleanup(func() { maxProjectFiles = old })
	home := machineHome(t, "review")
	code := filepath.Join(home, "code")
	write(t, filepath.Join(code, "api", "cfg", "tasks.json"), "x")
	require.NoError(t, os.Symlink("cfg", filepath.Join(code, "api", ".claude")))
	require.NoError(t, os.Symlink("cfg", filepath.Join(code, "api", ".vscode")))
	write(t, filepath.Join(code, "api", "next.config.mjs"), "x")
	write(t, filepath.Join(code, "api", "vite.config.js"), "x")
	a := artifactOf(t, New(Options{Projects: []string{code}}, fakeSystem(home)))
	prefix := under(t, a, code)
	n := 0
	for _, f := range a.Include {
		if strings.HasPrefix(f, prefix) {
			n++
		}
	}
	assert.Equal(t, 2, n, "the cap holds across the linked folders that the walk follows")
}

// under returns the path of dir in a.Include, with a trailing slash. The
// audit names a file by its path from the root of its volume.
func under(t *testing.T, a plugin.Artifact, dir string) string {
	t.Helper()
	rel, err := filepath.Rel(a.Path, dir)
	require.NoError(t, err)
	return filepath.ToSlash(rel) + "/"
}

// projectTree is a folder of repositories with control files, declared
// package files, installed packages and a package cache.
var projectTree = []string{
	"app/package.json", "app/package-lock.json", "app/next.config.mjs", "app/src/index.ts",
	"app/node_modules/left-pad/package.json",
	"app/node_modules/left-pad/test/fixture/package.json",
	"app/node_modules/left-pad/postcss.config.js",
	"app/node_modules/@scope/x/package.json",
	"app/node_modules/a/node_modules/b/package.json",
	"app/node_modules/.pnpm/c@1.0.0/node_modules/c/package.json",
	"app/node_modules/.cache/d/package.json",
	"py/requirements.txt",
	"py/.venv/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA",
	"py/.venv/lib/python3.12/site-packages/requests/__init__.py",
	"py/.venv/lib/python3.12/site-packages/requests/vendor/x.dist-info/METADATA",
	"rs/target/release/Cargo.lock",
	"go/pkg/mod/example.com/x@v1.0.0/go.mod",
	"go/pkg/mod/example.com/x@v1.0.0/next.config.js",
}

// includeUnder returns the files of a.Include under dir, relative to dir.
func includeUnder(t *testing.T, a plugin.Artifact, dir string) []string {
	t.Helper()
	return filesUnder(t, a, dir, a.Include)
}

// controlOnlyUnder returns the files of a.ControlOnly under dir, relative to
// dir.
func controlOnlyUnder(t *testing.T, a plugin.Artifact, dir string) []string {
	t.Helper()
	return filesUnder(t, a, dir, a.ControlOnly)
}

func filesUnder(t *testing.T, a plugin.Artifact, dir string, files []string) []string {
	t.Helper()
	prefix := under(t, a, dir)
	var got []string
	for _, f := range files {
		if rel, ok := strings.CutPrefix(f, prefix); ok {
			got = append(got, rel)
		}
	}
	return got
}

// TestAuditProjectsDefaultReadsTheControlFilesOnly pins the files that an
// audit with no --packages reads: the same files as before --packages came.
// Each one is control only, so a package.json gives no package.
func TestAuditProjectsDefaultReadsTheControlFilesOnly(t *testing.T) {
	home := machineHome(t, "review")
	code := filepath.Join(home, "code")
	for _, f := range projectTree {
		write(t, filepath.Join(code, filepath.FromSlash(f)), `{"name": "x", "version": "1.0.0"}`)
	}
	a := artifactOf(t, New(Options{Projects: []string{code}}, fakeSystem(home)))
	want := []string{"app/package.json", "app/next.config.mjs", "go/pkg/mod/example.com/x@v1.0.0/next.config.js"}
	assert.ElementsMatch(t, want, includeUnder(t, a, code))
	assert.ElementsMatch(t, want, controlOnlyUnder(t, a, code))
	assert.Equal(t, a.Include, a.ControlOnly, "the files of the home are control only too")
}

func TestAuditProjectsPackages(t *testing.T) {
	controls := []string{"app/package.json", "app/next.config.mjs", "go/pkg/mod/example.com/x@v1.0.0/next.config.js"}
	declared := []string{"app/package-lock.json", "py/requirements.txt"}
	installed := []string{
		"app/node_modules/left-pad/package.json",
		"app/node_modules/@scope/x/package.json",
		"app/node_modules/a/node_modules/b/package.json",
		"app/node_modules/.pnpm/c@1.0.0/node_modules/c/package.json",
		"py/.venv/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA",
	}
	cases := []struct {
		packages    model.Packages
		want        [][]string
		controlOnly []string
	}{
		{model.PackagesDeclared, [][]string{controls, declared}, controls[1:]},
		{model.PackagesInstalled, [][]string{controls, installed}, controls},
		{model.PackagesAll, [][]string{controls, declared, installed}, controls[1:]},
	}
	for _, tc := range cases {
		t.Run(string(tc.packages), func(t *testing.T) {
			home := machineHome(t, "review")
			code := filepath.Join(home, "code")
			for _, f := range projectTree {
				write(t, filepath.Join(code, filepath.FromSlash(f)), `{"name": "x", "version": "1.0.0"}`)
			}
			a := artifactOf(t, New(Options{Projects: []string{code}, Packages: tc.packages}, fakeSystem(home)))
			var want []string
			for _, w := range tc.want {
				want = append(want, w...)
			}
			assert.ElementsMatch(t, want, includeUnder(t, a, code),
				"a package cache, the other folders of a package and the files of the controls in node_modules stay out")
			assert.ElementsMatch(t, tc.controlOnly, controlOnlyUnder(t, a, code),
				"a package.json that the selection reads gives its packages")
		})
	}
}

func TestAuditProjectsPackageCapKeepsTheControlFiles(t *testing.T) {
	old := maxPackageFiles
	maxPackageFiles = 1
	t.Cleanup(func() { maxPackageFiles = old })
	home := machineHome(t, "review")
	code := filepath.Join(home, "code")
	for _, f := range []string{
		"a/node_modules/x/package.json", "a/node_modules/y/package.json", "b/next.config.mjs", "c/vite.config.js",
	} {
		write(t, filepath.Join(code, filepath.FromSlash(f)), `{"name": "x", "version": "1.0.0"}`)
	}
	a := artifactOf(t, New(Options{Projects: []string{code}, Packages: model.PackagesInstalled}, fakeSystem(home)))
	assert.ElementsMatch(t, []string{"a/node_modules/x/package.json", "b/next.config.mjs", "c/vite.config.js"}, includeUnder(t, a, code),
		"the package cap holds apart from the cap of the control files, and the control files after it stay in")
	require.Len(t, a.Diagnostics, 1, "the report says that it misses packages")
	assert.Equal(t, CodePackageCap, a.Diagnostics[0].Code)
	assert.Equal(t, report.DiagnosticWarning, a.Diagnostics[0].Level)
	assert.Contains(t, a.Diagnostics[0].Message, code)

	a = artifactOf(t, New(Options{Projects: []string{code}, Packages: model.PackagesDeclared}, fakeSystem(home)))
	assert.Empty(t, a.Diagnostics)
}

func TestProjectWalkStopsEnteringNodeModulesAtTheCap(t *testing.T) {
	cases := []struct {
		name    string
		full    bool
		in      string
		folder  string
		entered bool
	}{
		{"node_modules under the cap", false, "", "node_modules", true},
		{"node_modules at the cap", true, "", "node_modules", false},
		{"a package at the cap", true, "node_modules", "node_modules/x", false},
		{"a source folder at the cap", true, "", "src", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			w := projectWalk{installed: true, pkgsFull: tc.full}
			p := filepath.Join(dir, filepath.FromSlash(tc.folder))
			s := w.enter(p, p, scope{controls: true, packages: true, in: tc.in})
			assert.Equal(t, tc.entered, s.packages)
		})
	}
}

func TestAuditProjectsLinksInPackageScope(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	home := machineHome(t, "review")
	code := filepath.Join(home, "code")
	write(t, filepath.Join(code, "app", "node_modules", ".pnpm", "c@1.0.0", "node_modules", "c", "package.json"), `{"name": "c", "version": "1.0.0"}`)
	require.NoError(t, os.Symlink(filepath.Join(".pnpm", "c@1.0.0", "node_modules", "c"), filepath.Join(code, "app", "node_modules", "c")))
	write(t, filepath.Join(code, "meta.json"), `{"name": "d", "version": "1.0.0"}`)
	require.NoError(t, os.MkdirAll(filepath.Join(code, "app", "node_modules", "d"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(code, "meta.json"), filepath.Join(code, "app", "node_modules", "d", "package.json")))
	a := artifactOf(t, New(Options{Projects: []string{code}, Packages: model.PackagesInstalled}, fakeSystem(home)))
	assert.ElementsMatch(t, []string{
		"app/node_modules/.pnpm/c@1.0.0/node_modules/c/package.json",
		"app/node_modules/d/package.json",
	}, includeUnder(t, a, code), "a linked package.json is read, and a linked package folder is read once, at its target")
}

// TestAuditProjectsReadsALinkedWorkspace reads an npm workspace, which npm
// installs as a link in node_modules, once, at its install path. A pnpm
// package that the walk reads at its own path gives no second record. Links
// between workspaces that make a cycle end the audit.
func TestAuditProjectsReadsALinkedWorkspace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	home := machineHome(t, "review")
	code := filepath.Join(home, "code")
	pkg := func(name string) string { return `{"name": "` + name + `", "version": "1.0.0"}` }
	link := func(target, name string) {
		t.Helper()
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(code, name)), 0o700))
		require.NoError(t, os.Symlink(filepath.FromSlash(target), filepath.Join(code, filepath.FromSlash(name))))
	}
	write(t, filepath.Join(code, "packages", "local", "package.json"), pkg("local"))
	write(t, filepath.Join(code, "packages", "local", "node_modules", "dep", "package.json"), pkg("dep"))
	write(t, filepath.Join(code, "packages", "ui", "package.json"), pkg("@acme/ui"))
	write(t, filepath.Join(code, "app", "node_modules", ".pnpm", "c@1.0.0", "node_modules", "c", "package.json"), pkg("c"))
	link("../../packages/local", "app/node_modules/local")
	link("../../../packages/ui", "app/node_modules/@acme/ui")
	link(".pnpm/c@1.0.0/node_modules/c", "app/node_modules/c")
	link("../../ui", "packages/local/node_modules/ui")
	link("../../local", "packages/ui/node_modules/local")

	a := auditWithin(t, New(Options{Projects: []string{code}, Packages: model.PackagesInstalled}, fakeSystem(home)))
	controls := []string{"packages/local/package.json", "packages/ui/package.json"}
	assert.ElementsMatch(t, append([]string{
		"app/node_modules/local/package.json",
		"app/node_modules/@acme/ui/package.json",
		"app/node_modules/.pnpm/c@1.0.0/node_modules/c/package.json",
		"packages/local/node_modules/dep/package.json",
		"packages/local/node_modules/ui/package.json",
		"packages/ui/node_modules/local/package.json",
	}, controls...), includeUnder(t, a, code), "a workspace gives one record at its install path, and a pnpm package one at its own path")
	assert.ElementsMatch(t, controls, controlOnlyUnder(t, a, code), "a workspace at its source path gives no package")

	a = artifactOf(t, New(Options{Projects: []string{code}}, fakeSystem(home)))
	assert.ElementsMatch(t, controls, includeUnder(t, a, code), "an audit with no --packages follows no package link")
}

// TestAuditProjectsReadsALinkedPackageOutOfTheProject reads a linked
// package whose target is in a node_modules folder out of the --projects
// folder, such as the global virtual store of pnpm, at its install path. A
// linked scope folder gives each package in it. A link to a machine package
// folder gives no record when the audit reads that folder, and one record
// with the machine packages off.
func TestAuditProjectsReadsALinkedPackageOutOfTheProject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	for _, off := range []bool{false, true} {
		t.Run(fmt.Sprintf("machine packages off %v", off), func(t *testing.T) {
			home := machineHome(t, "review")
			code := filepath.Join(home, "code")
			modules := filepath.Join(code, "app", "node_modules")
			store := filepath.Join(home, "store", "node_modules", ".pnpm", "ext@1.0.0", "node_modules", "ext")
			write(t, filepath.Join(store, "package.json"), `{"name": "ext", "version": "1.0.0"}`)
			write(t, filepath.Join(home, "scopes", "@acme", "ui", "package.json"), `{"name": "@acme/ui", "version": "1.0.0"}`)
			write(t, filepath.Join(home, "scopes", "@acme", "api", "package.json"), `{"name": "@acme/api", "version": "1.0.0"}`)
			require.NoError(t, os.MkdirAll(modules, 0o700))
			require.NoError(t, os.Symlink(store, filepath.Join(modules, "ext")))
			require.NoError(t, os.Symlink(filepath.Join(home, "scopes", "@acme"), filepath.Join(modules, "@acme")))
			require.NoError(t, os.Symlink(filepath.Join(home, ".npm-global", "lib", "node_modules", "left-pad"), filepath.Join(modules, "left-pad")))

			a := artifactOf(t, New(Options{Projects: []string{code}, Packages: model.PackagesInstalled, NoMachinePackages: off}, fakeSystem(home)))
			want := []string{
				"app/node_modules/ext/package.json",
				"app/node_modules/@acme/ui/package.json",
				"app/node_modules/@acme/api/package.json",
			}
			if off {
				want = append(want, "app/node_modules/left-pad/package.json")
			}
			assert.ElementsMatch(t, want, includeUnder(t, a, code))
		})
	}
}

// TestAuditProjectsReadsALinkedPackageThatTheAuditDoesNotRead gives one
// record at the install path for a link to a package that the audit does
// not read at its own path: a package in the dist/node_modules of another
// package, and a package in the node_modules of a global package. A link to
// a package of the pnpm store, which the walk reads, gives no second record.
func TestAuditProjectsReadsALinkedPackageThatTheAuditDoesNotRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	home := machineHome(t, "review")
	code := filepath.Join(home, "code")
	modules := filepath.Join(code, "app", "node_modules")
	nested := filepath.Join(modules, "pkg", "dist", "node_modules", "inner")
	global := filepath.Join(home, ".npm-global", "lib", "node_modules", "tool", "node_modules", "dep")
	store := filepath.Join(modules, ".pnpm", "c@1.0.0", "node_modules", "c")
	for _, dir := range []string{nested, global, store} {
		write(t, filepath.Join(dir, "package.json"), `{"name": "`+filepath.Base(dir)+`", "version": "1.0.0"}`)
	}
	write(t, filepath.Join(modules, "pkg", "package.json"), `{"name": "pkg", "version": "1.0.0"}`)
	for name, target := range map[string]string{"inner": nested, "dep": global, "c": store} {
		require.NoError(t, os.Symlink(target, filepath.Join(modules, name)))
	}

	a := artifactOf(t, New(Options{Projects: []string{code}, Packages: model.PackagesInstalled}, fakeSystem(home)))
	assert.ElementsMatch(t, []string{
		"app/node_modules/pkg/package.json",
		"app/node_modules/inner/package.json",
		"app/node_modules/dep/package.json",
		"app/node_modules/.pnpm/c@1.0.0/node_modules/c/package.json",
	}, includeUnder(t, a, code))
}

// TestAuditProjectsReadsALinkedPackageInAMachineFolderUnderTheProject
// gives one record for a link to a package deep in a machine package
// folder that --projects holds, as --projects ~ does. The walk skips the
// machine folder, and the machine read takes only its direct packages.
func TestAuditProjectsReadsALinkedPackageInAMachineFolderUnderTheProject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	home := machineHome(t, "review")
	modules := filepath.Join(home, "code", "app", "node_modules")
	dep := filepath.Join(home, ".npm-global", "lib", "node_modules", "tool", "node_modules", "dep")
	write(t, filepath.Join(dep, "package.json"), `{"name": "dep", "version": "1.0.0"}`)
	require.NoError(t, os.MkdirAll(modules, 0o700))
	require.NoError(t, os.Symlink(dep, filepath.Join(modules, "dep")))

	a := artifactOf(t, New(Options{Projects: []string{home}, Packages: model.PackagesInstalled}, fakeSystem(home)))
	assert.Contains(t, includeUnder(t, a, home), "code/app/node_modules/dep/package.json")
}

// TestAuditProjectsSkipsALinkedScopePackageInAGoModuleCache gives no record
// for a package of a linked scope that resolves into the Go module cache,
// and keeps the record of a package of the same scope out of the cache.
func TestAuditProjectsSkipsALinkedScopePackageInAGoModuleCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	home := machineHome(t, "review")
	cached := filepath.Join(home, "modcache", "example.org", "demo@v1.2.0", "node_modules", "ui")
	write(t, filepath.Join(cached, "package.json"), `{"name": "@acme/ui", "version": "1.0.0"}`)
	scope := filepath.Join(home, "shared", "acme")
	write(t, filepath.Join(scope, "kit", "package.json"), `{"name": "@acme/kit", "version": "1.0.0"}`)
	require.NoError(t, os.Symlink(cached, filepath.Join(scope, "ui")))
	modules := filepath.Join(home, "code", "app", "node_modules")
	require.NoError(t, os.MkdirAll(modules, 0o700))
	require.NoError(t, os.Symlink(scope, filepath.Join(modules, "@acme")))
	sys := fakeSystem(home)
	sys.Getenv = func(name string) string {
		if name == "GOMODCACHE" {
			return filepath.Join(home, "modcache")
		}
		return ""
	}

	a := artifactOf(t, New(Options{Projects: []string{filepath.Join(home, "code")}, Packages: model.PackagesInstalled}, sys))
	got := includeUnder(t, a, filepath.Join(home, "code"))
	assert.Contains(t, got, "app/node_modules/@acme/kit/package.json")
	assert.NotContains(t, got, "app/node_modules/@acme/ui/package.json", "a package in the module cache gives no record")
}

// TestAuditProjectsGivesOneRecordForALinkIntoARepositoryWithASkippedName
// reads a package in a git repository named target at its own path, as the
// walk enters such a repository, and gives the link to it no second record.
func TestAuditProjectsGivesOneRecordForALinkIntoARepositoryWithASkippedName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	code := t.TempDir()
	foo := filepath.Join(code, "target", "app", "node_modules", "foo")
	write(t, filepath.Join(foo, "package.json"), `{"name": "foo", "version": "1.0.0"}`)
	write(t, filepath.Join(code, "target", ".git", "HEAD"), "ref: refs/heads/main\n")
	require.NoError(t, os.MkdirAll(filepath.Join(code, "node_modules"), 0o700))
	require.NoError(t, os.Symlink(foo, filepath.Join(code, "node_modules", "foo")))

	a := artifactOf(t, New(Options{Projects: []string{code}, Packages: model.PackagesInstalled}, fakeSystem(machineHome(t, "review"))))
	got := includeUnder(t, a, code)
	assert.Contains(t, got, "target/app/node_modules/foo/package.json")
	assert.NotContains(t, got, "node_modules/foo/package.json", "the link gives no second record")
}

// TestAuditProjectsReadsALinkIntoAPackageCacheUnderALinkedProject keeps the
// install-path record of a linked package whose target the walk reads only
// under a package cache name. The --projects folder ~/.gradle links to the
// code folder, so the walk sees code/caches as .gradle/caches and reads no
// package file in it.
func TestAuditProjectsReadsALinkIntoAPackageCacheUnderALinkedProject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	home := t.TempDir()
	code := filepath.Join(home, "code")
	foo := filepath.Join(code, "caches", "target", "node_modules", "foo")
	write(t, filepath.Join(foo, "package.json"), `{"name": "foo", "version": "1.0.0"}`)
	write(t, filepath.Join(code, "caches", "target", ".git", "HEAD"), "ref: refs/heads/main\n")
	require.NoError(t, os.MkdirAll(filepath.Join(code, "node_modules"), 0o700))
	require.NoError(t, os.Symlink(foo, filepath.Join(code, "node_modules", "foo")))
	project := filepath.Join(home, ".gradle")
	require.NoError(t, os.Symlink(code, project))

	a := artifactOf(t, New(Options{Projects: []string{project}, Packages: model.PackagesInstalled, NoMachinePackages: true}, fakeSystem(machineHome(t, "review"))))
	got := includeUnder(t, a, project)
	assert.NotContains(t, got, "caches/target/node_modules/foo/package.json", "the walk reads no package file in .gradle/caches")
	assert.Contains(t, got, "node_modules/foo/package.json", "the link keeps the only record of foo")
}

// TestAuditAllUsersFencesAWorkspaceLinkIntoAnotherHome reads a workspace
// that a --projects folder out of each home links to in the home of another
// user through the fence of that home. A file that the user swaps for a
// link out of the home after vet found it gives nothing.
func TestAuditAllUsersFencesAWorkspaceLinkIntoAnotherHome(t *testing.T) {
	sys, _, alice, private := otherUser(t)
	write(t, filepath.Join(private, "package.json"), `{"name": "secret", "version": "1.0.0"}`)
	local := filepath.Join(alice, "packages", "local")
	write(t, filepath.Join(local, "package.json"), `{"name": "local", "version": "1.0.0"}`)
	code := realPath(t.TempDir())
	modules := filepath.Join(code, "app", "node_modules")
	require.NoError(t, os.MkdirAll(modules, 0o700))
	require.NoError(t, os.Symlink(local, filepath.Join(modules, "local")))

	a := artifactOf(t, New(Options{AllUsers: true, Projects: []string{code}, Packages: model.PackagesInstalled}, sys))
	name := under(t, a, code) + "app/node_modules/local/package.json"
	require.Contains(t, a.Include, name)
	require.NoError(t, os.Remove(filepath.Join(local, "package.json")))
	require.NoError(t, os.Symlink(filepath.Join(private, "package.json"), filepath.Join(local, "package.json")))
	_, err := fs.ReadFile(a.Root, name)
	assert.Error(t, err, "the engine reads the workspace through the fence of the home of alice")
}

// TestAuditAllUsersFencesAPackageOfALinkedScope reads a package of a
// linked scope through the fence of its own target. The scope links to a
// shared folder out of each home, and a package in it links into the home
// of alice. A swap of its package.json after the walk gives nothing.
func TestAuditAllUsersFencesAPackageOfALinkedScope(t *testing.T) {
	sys, _, alice, private := otherUser(t)
	write(t, filepath.Join(private, "package.json"), `{"name": "secret", "version": "1.0.0"}`)
	ui := filepath.Join(alice, "packages", "ui")
	write(t, filepath.Join(ui, "package.json"), `{"name": "@acme/ui", "version": "1.0.0"}`)
	shared := realPath(t.TempDir())
	require.NoError(t, os.Symlink(ui, filepath.Join(shared, "ui")))
	code := realPath(t.TempDir())
	modules := filepath.Join(code, "app", "node_modules")
	require.NoError(t, os.MkdirAll(modules, 0o700))
	require.NoError(t, os.Symlink(shared, filepath.Join(modules, "@acme")))

	a := artifactOf(t, New(Options{AllUsers: true, Projects: []string{code}, Packages: model.PackagesInstalled}, sys))
	name := under(t, a, code) + "app/node_modules/@acme/ui/package.json"
	require.Contains(t, a.Include, name)
	require.NoError(t, os.Remove(filepath.Join(ui, "package.json")))
	require.NoError(t, os.Symlink(filepath.Join(private, "package.json"), filepath.Join(ui, "package.json")))
	_, err := fs.ReadFile(a.Root, name)
	assert.Error(t, err, "the engine reads the package through the fence of the home of alice")
}

// TestAuditAllUsersFencesALinkedWorkspace reads a linked workspace of
// another user through the fence of the home. A link inside the home works,
// and the walk does not follow a link out of it.
func TestAuditAllUsersFencesALinkedWorkspace(t *testing.T) {
	sys, _, alice, private := otherUser(t)
	write(t, filepath.Join(private, "pkg", "package.json"), `{"name": "secret", "version": "1.0.0"}`)
	write(t, filepath.Join(private, "cfg", "tasks.json"), "{}")
	code := filepath.Join(alice, "code")
	local := filepath.Join(code, "packages", "local")
	write(t, filepath.Join(local, "package.json"), `{"name": "local", "version": "1.0.0"}`)
	modules := filepath.Join(code, "app", "node_modules")
	require.NoError(t, os.MkdirAll(modules, 0o700))
	require.NoError(t, os.Symlink(local, filepath.Join(modules, "local")))
	require.NoError(t, os.Symlink(filepath.Join(private, "pkg"), filepath.Join(modules, "out")))
	require.NoError(t, os.Symlink(filepath.Join(private, "cfg"), filepath.Join(code, "app", ".vscode")))

	a := artifactOf(t, New(Options{AllUsers: true, Projects: []string{code}, Packages: model.PackagesInstalled}, sys))
	got := includeUnder(t, a, code)
	assert.Contains(t, got, "app/node_modules/local/package.json", "a link inside the home works")
	assert.NotContains(t, got, "app/node_modules/out/package.json", "the walk does not follow a package link out of the home")
	assert.NotContains(t, got, "app/.vscode/tasks.json", "the walk does not follow a config link out of the home")

	name := under(t, a, code) + "app/node_modules/local/package.json"
	data, err := fs.ReadFile(a.Root, name)
	require.NoError(t, err)
	assert.Contains(t, string(data), `"local"`)
	require.NoError(t, os.Remove(filepath.Join(modules, "local")))
	require.NoError(t, os.Symlink(filepath.Join(private, "pkg"), filepath.Join(modules, "local")))
	_, err = fs.ReadFile(a.Root, name)
	assert.Error(t, err, "the engine reads the workspace through the fence of the home")
}

func TestPackageCache(t *testing.T) {
	cases := map[string]bool{
		"/home/a/go/pkg/mod":          true,
		"/home/a/.cache":              true,
		"/home/a/.cargo/registry":     true,
		"/home/a/.m2/repository":      true,
		"/home/a/.gradle/caches":      true,
		"/home/a/.npm":                true,
		"/home/a/.pnpm-store":         true,
		"/Users/a/Library/Caches":     true,
		"/Users/a/Library/Caches/pip": true,
		"/home/a/.cache/x/y":          true,
		"/home/a/.cachex/y":           false,
		"/home/a/code/mod":            false,
		"/home/a/Library":             false,
	}
	for p, want := range cases {
		assert.Equal(t, want, packageCache(filepath.FromSlash(p)), p)
	}
}

// TestAuditProjectsReadsNoPackageFileOfAGoModuleCache keeps the package files
// of the Go module cache out, and makes its control files control only, at
// the default path and at the path that GOMODCACHE or GOPATH names.
func TestAuditProjectsReadsNoPackageFileOfAGoModuleCache(t *testing.T) {
	cases := []struct {
		name  string
		cache string
		env   map[string]string
		// link is a link in the home to the cache, by which GOMODCACHE names it.
		link string
	}{
		{"default", "go/pkg/mod", nil, ""},
		{"GOPATH", "workspace/.go/pkg/mod", map[string]string{"GOPATH": "workspace/.go"}, ""},
		{"GOPATH with two folders", "workspace/.go/pkg/mod", map[string]string{"GOPATH": "workspace/.go" + string(os.PathListSeparator) + "other"}, ""},
		{"GOMODCACHE", "workspace/modcache", map[string]string{"GOMODCACHE": "workspace/modcache", "GOPATH": "workspace/.go"}, ""},
		{"GOMODCACHE by a link", "workspace/modcache", map[string]string{"GOMODCACHE": "modlink"}, "modlink"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.link != "" && runtime.GOOS == "windows" {
				t.Skip("the test makes symbolic links")
			}
			home := machineHome(t, "review")
			mod := filepath.Join(home, filepath.FromSlash(tc.cache), "example.org", "demo@v1.2.0")
			write(t, filepath.Join(mod, "go.mod"), "module example.org/demo\n")
			write(t, filepath.Join(mod, "web", "package.json"), `{"name": "web", "version": "1.0.0"}`)
			write(t, filepath.Join(home, "workspace", "app", "go.mod"), "module example.org/app\n")
			if tc.link != "" {
				require.NoError(t, os.Symlink(filepath.Join(home, filepath.FromSlash(tc.cache)), filepath.Join(home, tc.link)))
			}
			sys := fakeSystem(home)
			sys.Getenv = func(name string) string {
				if v, ok := tc.env[name]; ok {
					var out []string
					for _, p := range filepath.SplitList(v) {
						out = append(out, filepath.Join(home, filepath.FromSlash(p)))
					}
					return strings.Join(out, string(os.PathListSeparator))
				}
				return ""
			}
			for _, dir := range []string{home, mod} {
				a := artifactOf(t, New(Options{Projects: []string{dir}, Packages: model.PackagesAll}, sys))
				got := includeUnder(t, a, home)
				webJSON := filepath.ToSlash(filepath.Join(tc.cache, "example.org", "demo@v1.2.0", "web", "package.json"))
				assert.NotContains(t, got, filepath.ToSlash(filepath.Join(tc.cache, "example.org", "demo@v1.2.0", "go.mod")), dir)
				assert.Contains(t, got, webJSON, "the controls read a file in the cache")
				assert.Contains(t, controlOnlyUnder(t, a, home), webJSON, "a file in the cache gives no package")
				if dir != mod {
					assert.Contains(t, got, "workspace/app/go.mod")
				}
			}
		})
	}
}

func TestGoModCache(t *testing.T) {
	abs := func(p string) string { return filepath.Join(t.TempDir(), p) }
	gopath, modcache := abs("gopath"), abs("modcache")
	cases := []struct {
		name string
		vars map[string]string
		want string
	}{
		{"none", nil, ""},
		{"GOMODCACHE", map[string]string{"GOMODCACHE": modcache, "GOPATH": gopath}, modcache},
		{"GOPATH", map[string]string{"GOPATH": gopath + string(os.PathListSeparator) + abs("other")}, filepath.Join(gopath, "pkg", "mod")},
		{"relative GOMODCACHE", map[string]string{"GOMODCACHE": "modcache", "GOPATH": gopath}, filepath.Join(gopath, "pkg", "mod")},
		{"relative GOPATH", map[string]string{"GOPATH": "gopath"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, goModCache(envOf(tc.vars)))
		})
	}
}

// TestAuditProjectsSkipsMachineFolders reads a machine package folder once,
// as an endpoint manifest, when --projects holds it, as --projects ~ does.
func TestAuditProjectsSkipsMachineFolders(t *testing.T) {
	home := machineHome(t, "review")
	site := filepath.Join(home, ".local", "lib", "python3.11", "site-packages")
	write(t, filepath.Join(site, "requests-2.31.0.dist-info", "METADATA"), "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n")
	write(t, filepath.Join(home, "code", "app", "node_modules", "x", "package.json"), `{"name": "x", "version": "1.0.0"}`)
	sys := fakeSystem(home)
	sys.OS = "linux"
	a := artifactOf(t, New(Options{Projects: []string{home}, Packages: model.PackagesInstalled}, sys))
	got := includeUnder(t, a, home)
	assert.Contains(t, got, "code/app/node_modules/x/package.json")
	assert.NotContains(t, got, ".local/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA")
	assert.NotContains(t, got, ".npm-global/lib/node_modules/left-pad/package.json")
	var paths []string
	for _, m := range a.Manifests {
		paths = append(paths, m.Path)
	}
	assert.Contains(t, paths, site, "the audit reads the folder as a machine package folder")
}

func TestAuditMachinePackagesOff(t *testing.T) {
	home := machineHome(t, "review")
	cli := filepath.Join(home, ".npm-global", "lib", "node_modules", "npm", "lib", "cli.js")
	write(t, cli, "module.exports = require('./npm')\n")
	a := artifactOf(t, New(Options{NoMachinePackages: true}, fakeSystem(home)))
	for _, m := range a.Manifests {
		assert.NotEqual(t, string(npmGlobal), m.Extractor, "no package of a machine package folder")
	}
	rel, err := filepath.Rel(a.Path, cli)
	require.NoError(t, err)
	assert.Contains(t, a.Include, filepath.ToSlash(rel), "vet still checks the npm entry scripts")
}

func TestNPMEntryFilesOfAnotherVolume(t *testing.T) {
	volume := func(p string) string {
		if strings.HasPrefix(filepath.ToSlash(p), "/d/") {
			return "D:"
		}
		return "C:"
	}
	roots := []packageRoot{
		{kind: npmGlobal, path: filepath.FromSlash("/c/npm/node_modules")},
		{kind: npmGlobal, path: filepath.FromSlash("/d/node/node_modules")},
		{kind: goBin, path: filepath.FromSlash("/d/go/bin")},
	}
	files, outside := npmEntryFiles(roots, filepath.FromSlash("/c/"), volume)
	assert.Len(t, files, 4, "the four entry scripts of the folder on the volume of the home")
	assert.Equal(t, []string{filepath.FromSlash("/d/node/node_modules")}, outside, "one line for each folder on another volume")
}

func TestOtherVolumeDiagnostic(t *testing.T) {
	d := otherVolume(`D:\node\node_modules`, `C:\`)
	assert.Equal(t, CodeOtherVolume, d.Code)
	assert.Equal(t, report.DiagnosticWarning, d.Level)
	assert.Contains(t, d.Message, `D:\node\node_modules`)
	assert.Contains(t, d.Message, "does not check its npm entry scripts")
}

// npmLayouts are the OS values whose npm prefix layout a test selects:
// PREFIX/lib/node_modules, and PREFIX\node_modules on Windows. Each test
// runs on each OS with both layouts.
var npmLayouts = []string{"linux", "windows"}

// prefixPackage writes the package name in the global npm folder of prefix,
// with the layout of goos, and returns the folder.
func prefixPackage(t *testing.T, goos, prefix, name string) string {
	t.Helper()
	root := npmPrefixRoot(goos, prefix)
	write(t, filepath.Join(root, name, "package.json"), `{"name": "`+name+`", "version": "1.0.0"}`)
	return root
}

func manifestPaths(a plugin.Artifact) []string {
	var out []string
	for _, m := range a.Manifests {
		out = append(out, m.Path)
	}
	return out
}

// TestAuditAllUsersReadsTheNPMRCOfEachHome expands the .npmrc of a second
// home with that home, not with the home of the user that runs vet.
func TestAuditAllUsersReadsTheNPMRCOfEachHome(t *testing.T) {
	for _, goos := range npmLayouts {
		t.Run(goos, func(t *testing.T) {
			root, alice := machineHome(t, "root-skill"), machineHome(t, "alice-skill")
			write(t, filepath.Join(alice, ".npmrc"), "prefix=${HOME}/.npm-packages\n")
			aliceNPM := prefixPackage(t, goos, filepath.Join(alice, ".npm-packages"), "alice-cli")
			rootNPM := prefixPackage(t, goos, filepath.Join(root, ".npm-packages"), "root-cli")
			sys := fakeSystem(root, alice)
			sys.OS = goos
			sys.Getenv = envOf(map[string]string{"HOME": root})
			paths := manifestPaths(artifactOf(t, New(Options{AllUsers: true}, sys)))
			assert.Contains(t, paths, aliceNPM)
			assert.NotContains(t, paths, rootNPM)
		})
	}
}

func TestAuditProjectsControlCapKeepsThePackages(t *testing.T) {
	old := maxProjectFiles
	maxProjectFiles = 1
	t.Cleanup(func() { maxProjectFiles = old })
	home := machineHome(t, "review")
	code := filepath.Join(home, "code")
	for _, f := range []string{"a/next.config.mjs", "a/vite.config.js", "b/node_modules/x/package.json"} {
		write(t, filepath.Join(code, filepath.FromSlash(f)), `{"name": "x", "version": "1.0.0"}`)
	}
	a := artifactOf(t, New(Options{Projects: []string{code}, Packages: model.PackagesInstalled}, fakeSystem(home)))
	assert.ElementsMatch(t, []string{"a/next.config.mjs", "b/node_modules/x/package.json"}, includeUnder(t, a, code))
}

// auditWithin runs the audit and fails when it does not finish in time.
func auditWithin(t *testing.T, s *Source) plugin.Artifact {
	t.Helper()
	done := make(chan plugin.Artifact, 1)
	go func() {
		for a, err := range s.Artifacts(context.Background()) {
			assert.NoError(t, err)
			done <- a
		}
	}()
	select {
	case a := <-done:
		return a
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the audit did not finish")
	}
	return plugin.Artifact{}
}

func TestAuditSkipsAnNPMRCThatIsNotAFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no FIFO on Windows")
	}
	home := machineHome(t, "review")
	require.NoError(t, mkfifo(filepath.Join(home, ".npmrc")))
	a := auditWithin(t, New(Options{}, fakeSystem(home)))
	assert.Equal(t, plugin.ArtifactEndpoint, a.Kind, "a FIFO .npmrc does not stop the audit")
}

func TestAuditSkipsAPackageJSONThatIsNotAFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no FIFO on Windows")
	}
	home := machineHome(t, "review")
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".npm-global", "lib", "node_modules", "pipe"), 0o700))
	require.NoError(t, mkfifo(filepath.Join(home, ".npm-global", "lib", "node_modules", "pipe", "package.json")))
	a := auditWithin(t, New(Options{}, fakeSystem(home)))
	for _, m := range a.Manifests {
		for _, p := range m.Packages {
			assert.NotEqual(t, "pipe", p.ID.RawName())
		}
	}
}

// TestAuditNPMRCWithAnEmptyVariable gives no prefix for a value with an
// empty variable. It would name a folder of the root of the file system.
// The same prefix with no variable gives the folder.
func TestAuditNPMRCWithAnEmptyVariable(t *testing.T) {
	cases := []struct {
		name  string
		value string
		read  bool
	}{
		{"an empty variable", "${VET_TEST_UNSET}", false},
		{"no variable", "", true},
	}
	for _, goos := range npmLayouts {
		for _, tc := range cases {
			t.Run(goos+"/"+tc.name, func(t *testing.T) {
				home := machineHome(t, "review")
				other := t.TempDir()
				npm := prefixPackage(t, goos, other, "stray")
				write(t, filepath.Join(home, ".npmrc"), "prefix="+tc.value+other+"\n")
				sys := fakeSystem(home)
				sys.OS = goos
				assert.Equal(t, tc.read, slices.Contains(manifestPaths(artifactOf(t, New(Options{}, sys))), npm))
			})
		}
	}
}

// TestAuditAllUsersKeepsAPrefixInTheHome drops the .npmrc prefix of another
// user that names a folder of root. The same prefix in the .npmrc of root
// gives the folder and its entry scripts.
func TestAuditAllUsersKeepsAPrefixInTheHome(t *testing.T) {
	cases := []struct {
		name string
		// alice writes the .npmrc, else root, the user that runs vet.
		alice bool
		read  bool
	}{
		{"another user", true, false},
		{"the current user", false, true},
	}
	for _, goos := range npmLayouts {
		for _, tc := range cases {
			t.Run(goos+"/"+tc.name, func(t *testing.T) {
				root, alice := machineHome(t, "root-skill"), machineHome(t, "alice-skill")
				secret := filepath.Join(root, ".secret-npm")
				npm := prefixPackage(t, goos, secret, "private-cli")
				cli := filepath.Join(npm, "npm", "lib", "cli.js")
				write(t, cli, "x")
				owner := root
				if tc.alice {
					owner = alice
				}
				write(t, filepath.Join(owner, ".npmrc"), "prefix="+secret+"\n")
				sys := fakeSystem(root, alice)
				sys.OS = goos
				a := artifactOf(t, New(Options{AllUsers: true}, sys))
				rel, err := filepath.Rel(a.Path, cli)
				require.NoError(t, err)
				assert.Equal(t, tc.read, slices.Contains(manifestPaths(a), npm), "the packages of the prefix")
				assert.Equal(t, tc.read, slices.Contains(a.Include, filepath.ToSlash(rel)), "the entry script of the prefix")
			})
		}
	}
}

// TestAuditHomeWithAGlobCharacter reads the global npm folder of a home
// directory whose name holds a glob character.
func TestAuditHomeWithAGlobCharacter(t *testing.T) {
	home := filepath.Join(t.TempDir(), "a[b]")
	write(t, filepath.Join(home, ".npm-global", "lib", "node_modules", "left-pad", "package.json"), `{"name": "left-pad", "version": "1.3.0"}`)
	paths := manifestPaths(artifactOf(t, New(Options{}, fakeSystem(home))))
	assert.Contains(t, paths, filepath.Join(home, ".npm-global", "lib", "node_modules"))
}

// TestAuditProjectsWithAProjectBinOnPath keeps the node_modules of a
// project in the walk when its node_modules/.bin is on PATH.
func TestAuditProjectsWithAProjectBinOnPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	home := machineHome(t, "review")
	app := filepath.Join(home, "code", "app")
	write(t, filepath.Join(app, "node_modules", "npm", "bin", "npm-cli.js"), "x")
	write(t, filepath.Join(app, "node_modules", "npm", "package.json"), `{"name": "npm", "version": "10.0.0"}`)
	write(t, filepath.Join(app, "node_modules", "a", "node_modules", "b", "package.json"), `{"name": "b", "version": "1.0.0"}`)
	require.NoError(t, os.MkdirAll(filepath.Join(app, "node_modules", ".bin"), 0o700))
	require.NoError(t, os.Symlink("../npm/bin/npm-cli.js", filepath.Join(app, "node_modules", ".bin", "npm")))
	sys := fakeSystem(home)
	sys.OS = "linux"
	sys.Getenv = envOf(map[string]string{"PATH": filepath.Join(app, "node_modules", ".bin")})
	a := artifactOf(t, New(Options{Projects: []string{filepath.Join(home, "code")}, Packages: model.PackagesInstalled}, sys))
	assert.ElementsMatch(t, []string{"app/node_modules/npm/package.json", "app/node_modules/a/node_modules/b/package.json"},
		includeUnder(t, a, filepath.Join(home, "code")))
}

// TestAuditProjectsReadMachineFoldersWithTheMachinePackagesOff reads the
// packages of a machine package folder under --projects when the audit
// does not read them as machine packages.
func TestAuditProjectsReadMachineFoldersWithTheMachinePackagesOff(t *testing.T) {
	home := machineHome(t, "review")
	site := filepath.Join(home, ".local", "lib", "python3.11", "site-packages")
	write(t, filepath.Join(site, "requests-2.31.0.dist-info", "METADATA"), "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n")
	sys := fakeSystem(home)
	sys.OS = "linux"
	a := artifactOf(t, New(Options{Projects: []string{home}, Packages: model.PackagesInstalled, NoMachinePackages: true}, sys))
	got := includeUnder(t, a, home)
	assert.Contains(t, got, ".local/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA")
	assert.Contains(t, got, ".npm-global/lib/node_modules/left-pad/package.json")
}

// otherUser makes the home directories of root and of alice for an audit
// with --all-users that root runs, and a private folder of root.
func otherUser(t *testing.T) (sys System, root, alice, private string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	root, alice = machineHome(t, "root-skill"), machineHome(t, "alice-skill")
	private = filepath.Join(root, "private")
	sys = fakeSystem(root, alice)
	sys.OS = "linux"
	return sys, root, alice, private
}

func manifestPackages(a plugin.Artifact, path string) []string {
	var out []string
	for _, m := range a.Manifests {
		if m.Path == path {
			for _, p := range m.Packages {
				out = append(out, p.ID.RawName())
			}
		}
	}
	return out
}

// TestAuditAllUsersFencesTheReadsOfAnotherUser reads each file of another
// user through the home directory of the user: a link out of it reads
// nothing, and a link inside it works.
func TestAuditAllUsersFencesTheReadsOfAnotherUser(t *testing.T) {
	sys, _, alice, private := otherUser(t)
	write(t, filepath.Join(private, "npmrc"), "prefix=${HOME}/.npm-packages\n")
	write(t, filepath.Join(alice, ".npm-packages", "lib", "node_modules", "real", "package.json"), `{"name": "real", "version": "1.0.0"}`)
	require.NoError(t, os.Symlink(filepath.Join(private, "npmrc"), filepath.Join(alice, ".npmrc")))

	npm := filepath.Join(alice, ".npm-global", "lib", "node_modules")
	write(t, filepath.Join(private, "pkg", "package.json"), `{"name": "stolen", "version": "1.0.0"}`)
	require.NoError(t, os.Symlink(filepath.Join(private, "pkg"), filepath.Join(npm, "stolen")))
	write(t, filepath.Join(alice, "src", "linked", "package.json"), `{"name": "linked", "version": "1.0.0"}`)
	require.NoError(t, os.Symlink(filepath.Join(alice, "src", "linked"), filepath.Join(npm, "linked")))

	site := filepath.Join(alice, ".local", "lib", "python3.11", "site-packages")
	write(t, filepath.Join(private, "METADATA"), "Metadata-Version: 2.1\nName: secret\nVersion: 1.0.0\n")
	require.NoError(t, os.MkdirAll(filepath.Join(site, "secret-1.0.0.dist-info"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(private, "METADATA"), filepath.Join(site, "secret-1.0.0.dist-info", "METADATA")))
	write(t, filepath.Join(alice, "meta", "METADATA"), "Metadata-Version: 2.1\nName: mine\nVersion: 1.0.0\n")
	require.NoError(t, os.MkdirAll(filepath.Join(site, "mine-1.0.0.dist-info"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(alice, "meta", "METADATA"), filepath.Join(site, "mine-1.0.0.dist-info", "METADATA")))

	a := artifactOf(t, New(Options{AllUsers: true}, sys))
	assert.Empty(t, manifestPackages(a, filepath.Join(alice, ".npm-packages", "lib", "node_modules")), "a linked .npmrc out of the home gives no prefix")
	got := manifestPackages(a, npm)
	assert.Contains(t, got, "linked", "a link inside the home works")
	assert.NotContains(t, got, "stolen", "a package folder that links out of the home is not read")
	got = manifestPackages(a, site)
	assert.Equal(t, []string{"mine"}, got, "a METADATA that links out of the home is not read")
}

// TestAuditCurrentUserFollowsLinksOutOfTheHome keeps the reads of the user
// that runs vet as they were: a link out of the home works.
func TestAuditCurrentUserFollowsLinksOutOfTheHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	home := machineHome(t, "review")
	elsewhere := t.TempDir()
	write(t, filepath.Join(elsewhere, "pkg", "package.json"), `{"name": "outside", "version": "1.0.0"}`)
	npm := filepath.Join(home, ".npm-global", "lib", "node_modules")
	require.NoError(t, os.Symlink(filepath.Join(elsewhere, "pkg"), filepath.Join(npm, "outside")))
	a := artifactOf(t, New(Options{}, fakeSystem(home)))
	assert.Contains(t, manifestPackages(a, npm), "outside")
}

// TestAuditSkipsAFIFOForAnExtractor gives no package for a FIFO in place of
// a file that an extractor reads, and does not wait on it.
func TestAuditSkipsAFIFOForAnExtractor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no FIFO on Windows")
	}
	home := machineHome(t, "review")
	site := filepath.Join(home, ".local", "lib", "python3.11", "site-packages")
	require.NoError(t, os.MkdirAll(filepath.Join(site, "pipe-1.0.0.dist-info"), 0o700))
	require.NoError(t, mkfifo(filepath.Join(site, "pipe-1.0.0.dist-info", "METADATA")))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "go", "bin"), 0o700))
	require.NoError(t, mkfifo(filepath.Join(home, "go", "bin", "tool")))
	sys := fakeSystem(home)
	sys.OS = "linux"
	a := auditWithin(t, New(Options{}, sys))
	assert.Empty(t, manifestPackages(a, site))

	g := folderFS(home)
	_, err := g.Open(filepath.ToSlash(filepath.Join("go", "bin", "tool")))
	assert.ErrorIs(t, err, errNotRegular, "the file system that the extractors read opens no FIFO")
}

// TestAuditAllUsersKeepsTheEntryScriptsInTheHome checks no npm entry script
// of another user that links out of the home of the user.
func TestAuditAllUsersKeepsTheEntryScriptsInTheHome(t *testing.T) {
	sys, _, alice, private := otherUser(t)
	write(t, filepath.Join(private, "secret.js"), "x")
	cli := filepath.Join(alice, ".npm-global", "lib", "node_modules", "npm", "lib", "cli.js")
	require.NoError(t, os.MkdirAll(filepath.Dir(cli), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(private, "secret.js"), cli))
	entry := filepath.Join(alice, ".npm-global", "lib", "node_modules", "npm", "bin", "npm-cli.js")
	write(t, entry, "x")
	a := artifactOf(t, New(Options{AllUsers: true}, sys))
	rel := func(p string) string {
		r, err := filepath.Rel(a.Path, p)
		require.NoError(t, err)
		return filepath.ToSlash(r)
	}
	assert.NotContains(t, a.Include, rel(cli))
	assert.Contains(t, a.Include, rel(entry))
}

// TestAuditAllUsersFencesTheFilesAfterDiscovery reads a file of another
// user through the Root of the artifact, which the engine and the controls
// use. A file that the user swaps for a link out of the home after the
// source found it gives nothing. A link inside the home works, and the
// files of the current user follow each link.
func TestAuditAllUsersFencesTheFilesAfterDiscovery(t *testing.T) {
	sys, root, alice, private := otherUser(t)
	write(t, filepath.Join(private, "secret.js"), "secret")
	write(t, filepath.Join(alice, "mine.js"), "mine")
	write(t, filepath.Join(alice, ".npmrc"), "prefix=${HOME}/.npm-custom\n")
	npm := filepath.Join(alice, ".npm-custom", "lib", "node_modules", "npm")
	cli, entry := filepath.Join(npm, "lib", "cli.js"), filepath.Join(npm, "bin", "npm-cli.js")
	write(t, cli, "cli")
	write(t, entry, "entry")
	tasks := filepath.Join(alice, ".vscode", "tasks.json")
	write(t, tasks, "{}")
	rootCLI := filepath.Join(root, ".npm-global", "lib", "node_modules", "npm", "lib", "cli.js")
	require.NoError(t, os.MkdirAll(filepath.Dir(rootCLI), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(private, "secret.js"), rootCLI))

	a := artifactOf(t, New(Options{AllUsers: true}, sys))
	rel := func(p string) string {
		r, err := filepath.Rel(a.Path, p)
		require.NoError(t, err)
		return filepath.ToSlash(r)
	}
	for _, f := range []string{cli, entry, tasks, rootCLI} {
		require.Contains(t, a.Include, rel(f))
	}

	// The user swaps the files after the source found them.
	for _, f := range []string{cli, tasks} {
		require.NoError(t, os.Remove(f))
		require.NoError(t, os.Symlink(filepath.Join(private, "secret.js"), f))
	}
	require.NoError(t, os.Remove(entry))
	require.NoError(t, os.Symlink(filepath.Join(alice, "mine.js"), entry))

	for _, f := range []string{cli, tasks} {
		_, err := fs.ReadFile(a.Root, rel(f))
		assert.Error(t, err, "%s links out of the home of alice", f)
	}
	data, err := fs.ReadFile(a.Root, rel(entry))
	require.NoError(t, err)
	assert.Equal(t, "mine", string(data), "a link inside the home works")
	data, err = fs.ReadFile(a.Root, rel(rootCLI))
	require.NoError(t, err)
	assert.Equal(t, "secret", string(data), "a file of the current user follows each link")
}

// TestAuditAllUsersFencesAProjectByAnotherName reads a --projects folder in
// the home of another user through the fence of that home, also when
// --projects names it by a link from outside the home. A file that the user
// swaps for a link out of the home gives nothing. A link inside the home
// works.
func TestAuditAllUsersFencesAProjectByAnotherName(t *testing.T) {
	sys, root, alice, private := otherUser(t)
	write(t, filepath.Join(private, "secret.js"), "secret")
	write(t, filepath.Join(alice, "mine.json"), "mine")
	project := filepath.Join(alice, "proj")
	tasks, mcp := filepath.Join(project, ".vscode", "tasks.json"), filepath.Join(project, ".mcp.json")
	write(t, tasks, "{}")
	write(t, mcp, "{}")
	alias := filepath.Join(root, "alias")
	require.NoError(t, os.Symlink(project, alias))

	a := artifactOf(t, New(Options{AllUsers: true, Projects: []string{alias}}, sys))
	rel := func(p string) string {
		r, err := filepath.Rel(a.Path, p)
		require.NoError(t, err)
		return filepath.ToSlash(r)
	}
	aliasTasks, aliasMCP := filepath.Join(alias, ".vscode", "tasks.json"), filepath.Join(alias, ".mcp.json")
	require.Contains(t, a.Include, rel(aliasTasks))
	require.Contains(t, a.Include, rel(aliasMCP))

	require.NoError(t, os.Remove(tasks))
	require.NoError(t, os.Symlink(filepath.Join(private, "secret.js"), tasks))
	require.NoError(t, os.Remove(mcp))
	require.NoError(t, os.Symlink(filepath.Join(alice, "mine.json"), mcp))

	_, err := fs.ReadFile(a.Root, rel(aliasTasks))
	assert.Error(t, err, "a file that links out of the home of alice gives nothing")
	data, err := fs.ReadFile(a.Root, rel(aliasMCP))
	require.NoError(t, err)
	assert.Equal(t, "mine", string(data), "a link inside the home works")
}

// TestAuditAllUsersFencesAMachineFolder reads a machine-wide npm folder
// through a fence of the folder with --all-users: a link inside the folder
// works, and a link out of it gives nothing, also when a user makes the
// link after vet found the file. The PATH of root names the folder too, and
// the fence holds for that name. The audit of the current user follows each
// link, as before.
func TestAuditAllUsersFencesAMachineFolder(t *testing.T) {
	for _, allUsers := range []bool{true, false} {
		t.Run(fmt.Sprintf("all users %v", allUsers), func(t *testing.T) {
			sys, _, _, private := otherUser(t)
			write(t, filepath.Join(private, "secret.js"), "secret")
			write(t, filepath.Join(private, "pkg", "package.json"), `{"name": "linked", "version": "1.0.0"}`)
			prefix := realPath(t.TempDir())
			write(t, filepath.Join(prefix, "bin", "node"), "ELF")
			npm := filepath.Join(prefix, "lib", "node_modules")
			write(t, filepath.Join(npm, ".store", "inside", "package.json"), `{"name": "inside", "version": "1.0.0"}`)
			write(t, filepath.Join(npm, ".store", "mine.js"), "mine")
			require.NoError(t, os.Symlink(filepath.Join(npm, ".store", "inside"), filepath.Join(npm, "inside")))
			require.NoError(t, os.Symlink(filepath.Join(private, "pkg"), filepath.Join(npm, "linked")))
			cli, entry, out := filepath.Join(npm, "npm", "lib", "cli.js"), filepath.Join(npm, "npm", "bin", "npm-cli.js"), filepath.Join(npm, "npm", "lib", "cli", "entry.js")
			write(t, cli, "cli")
			write(t, entry, "entry")
			require.NoError(t, os.MkdirAll(filepath.Dir(out), 0o700))
			require.NoError(t, os.Symlink(filepath.Join(private, "secret.js"), out))
			sys.Getenv = envOf(map[string]string{"PATH": filepath.Join(prefix, "bin")})
			sys.machineRoots = func() []packageRoot { return []packageRoot{{kind: npmGlobal, path: npm}} }

			a := artifactOf(t, New(Options{AllUsers: allUsers}, sys))
			got := manifestPackages(a, npm)
			assert.Contains(t, got, "inside", "a link inside the folder works")
			assert.Equal(t, !allUsers, slices.Contains(got, "linked"), "a package folder that links out of the folder")
			rel := func(p string) string {
				r, err := filepath.Rel(a.Path, p)
				require.NoError(t, err)
				return filepath.ToSlash(r)
			}
			require.Contains(t, a.Include, rel(cli))
			require.Contains(t, a.Include, rel(entry))
			assert.Equal(t, !allUsers, slices.Contains(a.Include, rel(out)), "an entry script that links out of the folder")

			// A user swaps the files after the source found them.
			require.NoError(t, os.Remove(cli))
			require.NoError(t, os.Symlink(filepath.Join(private, "secret.js"), cli))
			require.NoError(t, os.Remove(entry))
			require.NoError(t, os.Symlink(filepath.Join(npm, ".store", "mine.js"), entry))

			data, err := fs.ReadFile(a.Root, rel(cli))
			if allUsers {
				assert.Error(t, err, "an entry script that links out of the folder gives nothing")
			} else {
				require.NoError(t, err)
				assert.Equal(t, "secret", string(data), "the current user follows each link")
			}
			data, err = fs.ReadFile(a.Root, rel(entry))
			require.NoError(t, err)
			assert.Equal(t, "mine", string(data), "a link inside the folder works")
		})
	}
}

// TestAuditAllUsersFencesTheInventoryScanners reads the files of each
// inventory scanner of another user through the fence of the home: a link
// inside the home works, and a link out of it gives nothing. The scanners
// of the user that runs vet follow each link. Each file out of the home
// names a tool "secret". A walk does not follow a link at its root, for
// each user.
func TestAuditAllUsersFencesTheInventoryScanners(t *testing.T) {
	cases := []struct {
		name string
		kind string
		// files are written under the home ("~/") or out of it ("!/").
		files map[string]string
		// links map a link in the home to its target.
		links map[string]string
		want  []string
		// absent are the tools that no user gets.
		absent []string
	}{
		{
			name: "MCP config", kind: scanners.KindAITool,
			files: map[string]string{
				"!/mcp.json":          `{"mcpServers": {"secret": {"command": "x"}}}`,
				"~/dotfiles/mcp.json": `{"mcpServers": {"mine": {"command": "x"}}}`,
			},
			links: map[string]string{"~/.cursor/mcp.json": "!/mcp.json", "~/.codeium/windsurf/mcp_config.json": "~/dotfiles/mcp.json"},
			want:  []string{"mine"},
		},
		{
			name: "Claude Code user config", kind: scanners.KindAITool,
			files: map[string]string{
				"!/claude.json":          `{"mcpServers": {"secret": {"command": "x"}}}`,
				"~/dotfiles/plugin.json": `{"mcpServers": {"mine-plugin": {"command": "x"}}}`,
			},
			links: map[string]string{"~/.claude.json": "!/claude.json", "~/.claude/plugins/cache/o/p/1/.mcp.json": "~/dotfiles/plugin.json"},
			want:  []string{"mine-plugin"},
		},
		{
			name: "Claude Code plugin cache", kind: scanners.KindAITool,
			files: map[string]string{
				"!/plugin.json":          `{"mcpServers": {"secret": {"command": "x"}}}`,
				"~/dotfiles/claude.json": `{"mcpServers": {"mine-user": {"command": "x"}}}`,
			},
			links: map[string]string{"~/.claude.json": "~/dotfiles/claude.json", "~/.claude/plugins/cache/o/p/1/.mcp.json": "!/plugin.json"},
			want:  []string{"mine-user"},
		},
		{
			name: "a linked Claude Code plugin cache", kind: scanners.KindAITool,
			files: map[string]string{
				"!/claude.json":                    `{"mcpServers": {"secret": {"command": "x"}}}`,
				"~/dotfiles/cache/o/p/1/.mcp.json": `{"mcpServers": {"linked-cache": {"command": "x"}}}`,
			},
			links:  map[string]string{"~/.claude.json": "!/claude.json", "~/.claude/plugins/cache": "~/dotfiles/cache"},
			absent: []string{"linked-cache"},
		},
		{
			name: "agent skill", kind: scanners.KindAgentSkill,
			files: map[string]string{
				"!/skills/secret/SKILL.md": "---\nname: secret\n---\n",
				"!/SKILL.md":               "---\ndescription: secret\n---\n",
				"~/src/mine/SKILL.md":      "---\ndescription: mine\n---\n",
			},
			links: map[string]string{"~/.agents/skills": "!/skills", "~/.codex/skills/mine": "~/src/mine", "~/.cursor/skills/leak/SKILL.md": "!/SKILL.md"},
			want:  []string{"mine", "leak"},
		},
		{
			name: "plugin skill", kind: scanners.KindAgentSkill,
			files: map[string]string{
				"!/skills/secret/SKILL.md":        "---\nname: secret\n---\n",
				"~/dotfiles/skills/mine/SKILL.md": "---\nname: mine\n---\n",
			},
			links: map[string]string{"~/.claude/plugins/cache/o/p/1/skills": "!/skills", "~/.claude/plugins/marketplaces/m/plugins/q/skills": "~/dotfiles/skills"},
			want:  []string{"q/mine"},
		},
		{
			name: "IDE extension manifest", kind: scanners.KindIDEExtension,
			files: map[string]string{
				"!/extensions.json":   `[{"identifier": {"id": "secret.ext"}, "version": "1.0.0"}]`,
				"~/dotfiles/ext.json": `[{"identifier": {"id": "mine.ext"}, "version": "1.0.0"}]`,
			},
			links: map[string]string{"~/.cursor/extensions/extensions.json": "!/extensions.json", "~/.windsurf/extensions/extensions.json": "~/dotfiles/ext.json"},
			want:  []string{"mine.ext"},
		},
		{
			name: "Neovim plugin", kind: scanners.KindNvimPlugin,
			files: map[string]string{
				"!/lazy-lock.json":              `{"secret": {"commit": "abc", "branch": "main"}}`,
				"~/dotfiles/lazy/mine/init.lua": "x",
			},
			links: map[string]string{"~/.config/nvim/lazy-lock.json": "!/lazy-lock.json", "~/.local/share/nvim/lazy": "~/dotfiles/lazy"},
			want:  []string{"mine"},
		},
		{
			name: "Neovim git clone", kind: scanners.KindNvimPlugin,
			files: map[string]string{
				"~/.local/share/nvim/lazy/pointer/.git":    "gitdir: !/pointer\n",
				"~/.local/share/nvim/lazy/linked/init.lua": "x",
				"~/.local/share/nvim/lazy/mine/init.lua":   "x",
				"!/pointer/config":                         "[remote \"origin\"]\n\turl = https://github.com/secret/pointer\n",
				"!/linked/config":                          "[remote \"origin\"]\n\turl = https://github.com/secret/linked\n",
				"~/dotfiles/mine/config":                   "[remote \"origin\"]\n\turl = https://github.com/mine/mine\n",
			},
			links: map[string]string{"~/.local/share/nvim/lazy/linked/.git": "!/linked", "~/.local/share/nvim/lazy/mine/.git": "~/dotfiles/mine"},
			want:  []string{"mine/mine"},
		},
	}
	for _, tc := range cases {
		for _, current := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/current user %v", tc.name, current), func(t *testing.T) {
				sys, root, alice, _ := otherUser(t)
				sys.Scanners = func() ([]inventory.Scanner, error) { return scanners.Build([]string{tc.kind}) }
				home, out := alice, t.TempDir()
				if current {
					home = root
				}
				at := func(p string) string {
					if rest, ok := strings.CutPrefix(p, "!/"); ok {
						return filepath.Join(out, filepath.FromSlash(rest))
					}
					return filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(p, "~/")))
				}
				for p, data := range tc.files {
					write(t, at(p), strings.ReplaceAll(data, "!/", out+string(filepath.Separator)))
				}
				for link, target := range tc.links {
					require.NoError(t, os.MkdirAll(filepath.Dir(at(link)), 0o700))
					require.NoError(t, os.RemoveAll(at(link)))
					require.NoError(t, os.Symlink(at(target), at(link)))
				}

				a := artifactOf(t, New(Options{AllUsers: true}, sys))
				var names []string
				leaked := false
				for _, it := range a.Inventory {
					if it.User == nil || it.User.Name != filepath.Base(home) {
						continue
					}
					names = append(names, it.Name)
					leaked = leaked || strings.Contains(it.Name, "secret") || slices.ContainsFunc(slices.Collect(maps.Values(it.Details)), func(v string) bool {
						return strings.Contains(v, "secret")
					})
				}
				for _, w := range tc.want {
					assert.Contains(t, names, w, "a link inside the home works")
				}
				for _, w := range tc.absent {
					assert.NotContains(t, names, w, "a walk does not follow a link at its root")
				}
				assert.Equal(t, current, leaked, "a link out of the home gives a tool for the current user only")
			})
		}
	}
}

// TestAuditAllUsersFencesAFolderOfTheEnvironmentInAnotherHome reads a
// folder that the environment of root names in the home of another user
// through the fence of that home. The audit of the current user follows
// each link, as before.
func TestAuditAllUsersFencesAFolderOfTheEnvironmentInAnotherHome(t *testing.T) {
	cases := []struct {
		name string
		vars func(prefix string) map[string]string
	}{
		{"PATH", func(prefix string) map[string]string { return map[string]string{"PATH": filepath.Join(prefix, "bin")} }},
		{"NPM_CONFIG_PREFIX", func(prefix string) map[string]string { return map[string]string{"NPM_CONFIG_PREFIX": prefix} }},
	}
	for _, tc := range cases {
		for _, allUsers := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/all users %v", tc.name, allUsers), func(t *testing.T) {
				sys, _, alice, private := otherUser(t)
				write(t, filepath.Join(private, "pkg", "package.json"), `{"name": "secret", "version": "1.0.0"}`)
				write(t, filepath.Join(private, "secret.js"), "secret")
				prefix := filepath.Join(alice, "custom")
				npm := filepath.Join(prefix, "lib", "node_modules")
				write(t, filepath.Join(prefix, "bin", "node"), "ELF")
				write(t, filepath.Join(npm, "mine", "package.json"), `{"name": "mine", "version": "1.0.0"}`)
				require.NoError(t, os.Symlink(filepath.Join(private, "pkg"), filepath.Join(npm, "linked")))
				cli := filepath.Join(npm, "npm", "lib", "cli.js")
				require.NoError(t, os.MkdirAll(filepath.Dir(cli), 0o700))
				require.NoError(t, os.Symlink(filepath.Join(private, "secret.js"), cli))
				sys.Getenv = envOf(tc.vars(prefix))

				a := artifactOf(t, New(Options{AllUsers: allUsers}, sys))
				got := manifestPackages(a, npm)
				assert.Contains(t, got, "mine", "a link inside the home works")
				assert.Equal(t, !allUsers, slices.Contains(got, "secret"), "a package folder that links out of the home")
				rel, err := filepath.Rel(a.Path, cli)
				require.NoError(t, err)
				assert.Equal(t, !allUsers, slices.Contains(a.Include, filepath.ToSlash(rel)), "an entry script that links out of the home")
			})
		}
	}
}

// TestAuditAllUsersFencesAMovedMachineFolder keeps the reads of a
// machine-wide npm folder that a user can change in the folder, also when
// the user swaps the folder, or a folder above it, for a link to a private
// folder of root, before or after vet found it.
func TestAuditAllUsersFencesAMovedMachineFolder(t *testing.T) {
	for _, swap := range []string{"the folder", "the folder above it"} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/after discovery %v", swap, after), func(t *testing.T) {
				sys, _, _, private := otherUser(t)
				secret := filepath.Join(private, "lib", "node_modules")
				write(t, filepath.Join(secret, "secret", "package.json"), `{"name": "secret", "version": "1.0.0"}`)
				write(t, filepath.Join(secret, "npm", "lib", "cli.js"), "secret")
				npm := filepath.Join(realPath(t.TempDir()), "lib", "node_modules")
				write(t, filepath.Join(npm, "mine", "package.json"), `{"name": "mine", "version": "1.0.0"}`)
				write(t, filepath.Join(npm, "npm", "lib", "cli.js"), "cli")
				move := func() {
					from, to := npm, secret
					if swap != "the folder" {
						from, to = filepath.Dir(npm), filepath.Dir(secret)
					}
					require.NoError(t, os.Rename(from, from+".old"))
					require.NoError(t, os.Symlink(to, from))
				}
				if !after {
					move()
				}
				sys.machineRoots = func() []packageRoot { return []packageRoot{{kind: npmGlobal, path: npm}} }

				a := artifactOf(t, New(Options{AllUsers: true}, sys))
				if after {
					move()
					assert.Contains(t, manifestPackages(a, npm), "mine")
				}
				for _, m := range a.Manifests {
					for _, p := range m.Packages {
						assert.NotEqual(t, "secret", p.ID.RawName(), "a package of the private folder")
					}
				}
				for _, f := range a.Include {
					if data, err := fs.ReadFile(a.Root, f); err == nil {
						assert.NotEqual(t, "secret", string(data), "%s gives a file of the private folder", f)
					}
				}
			})
		}
	}
}

// TestAuditAllUsersKeepsTheRuleOfAMachineFolderThatLinksIntoAHome reads a
// machine-wide npm folder that a user links into the home of another user
// with the rule of a machine-wide folder, not as a folder of that home. The
// folder is not trusted, so its fence refuses the link and gives nothing.
func TestAuditAllUsersKeepsTheRuleOfAMachineFolderThatLinksIntoAHome(t *testing.T) {
	sys, _, alice, _ := otherUser(t)
	target := filepath.Join(alice, "x", "node_modules")
	write(t, filepath.Join(target, "alice-pkg", "package.json"), `{"name": "alice-pkg", "version": "1.0.0"}`)
	npm := filepath.Join(realPath(t.TempDir()), "lib", "node_modules")
	require.NoError(t, os.MkdirAll(filepath.Dir(npm), 0o700))
	require.NoError(t, os.Symlink(target, npm))
	sys.machineRoots = func() []packageRoot { return []packageRoot{{kind: npmGlobal, path: npm}} }

	a := artifactOf(t, New(Options{AllUsers: true}, sys))
	for _, m := range a.Manifests {
		for _, p := range m.Packages {
			assert.NotEqual(t, "alice-pkg", p.ID.RawName(), "%s reads a package of the home of alice as a machine package", m.Path)
		}
	}
}

// TestAuditAllUsersReadsATrustedMachineFolderWithNoFence follows each link
// of a machine-wide npm folder that only root can change, as the link of
// Debian from /usr/lib/node_modules/npm to /usr/share/nodejs/npm.
func TestAuditAllUsersReadsATrustedMachineFolderWithNoFence(t *testing.T) {
	sys, _, _, _ := otherUser(t)
	base := realPath(t.TempDir())
	npm, share := filepath.Join(base, "lib", "node_modules"), filepath.Join(base, "share", "npm")
	write(t, filepath.Join(share, "package.json"), `{"name": "npm", "version": "10.0.0"}`)
	write(t, filepath.Join(share, "lib", "cli.js"), "cli")
	require.NoError(t, os.MkdirAll(npm, 0o700))
	require.NoError(t, os.Symlink(share, filepath.Join(npm, "npm")))
	sys.machineRoots = func() []packageRoot { return []packageRoot{{kind: npmGlobal, path: npm}} }
	sys.trusted = func(dir string) bool { return dir == npm }

	a := artifactOf(t, New(Options{AllUsers: true}, sys))
	assert.Contains(t, manifestPackages(a, npm), "npm")
	rel, err := filepath.Rel(a.Path, filepath.Join(npm, "npm", "lib", "cli.js"))
	require.NoError(t, err)
	require.Contains(t, a.Include, filepath.ToSlash(rel))
	data, err := fs.ReadFile(a.Root, filepath.ToSlash(rel))
	require.NoError(t, err)
	assert.Equal(t, "cli", string(data))
}

// TestAuditAllUsersGivesTheCommandsOfPathToTheCurrentUser gives a CLI
// on the PATH of root to the inventory of root only. vet runs no command of
// PATH for the home of another user.
func TestAuditAllUsersGivesTheCommandsOfPathToTheCurrentUser(t *testing.T) {
	sys, root, alice, _ := otherUser(t)
	bin := t.TempDir()
	runs := filepath.Join(t.TempDir(), "runs")
	require.NoError(t, os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\necho run >> \"$VET_TEST_RUNS\"\necho 'Claude Code v1.2.3'\n"), 0o700))
	t.Setenv("VET_TEST_RUNS", runs)
	t.Setenv("PATH", bin)
	sys.Scanners = func() ([]inventory.Scanner, error) { return scanners.Build([]string{scanners.KindAITool}) }

	countRuns := func(o Options) (int, plugin.Artifact) {
		t.Helper()
		require.NoError(t, os.WriteFile(runs, nil, 0o600))
		a := artifactOf(t, New(o, sys))
		data, err := os.ReadFile(runs)
		require.NoError(t, err)
		return strings.Count(string(data), "run"), a
	}
	alone, _ := countRuns(Options{})
	all, a := countRuns(Options{AllUsers: true})
	owners := map[string]bool{}
	for _, it := range a.Inventory {
		if it.Type == report.InventoryTypeCLITool {
			owners[it.User.Name] = true
		}
	}
	assert.Equal(t, map[string]bool{filepath.Base(root): true}, owners, "the CLI of root is not a tool of %s", filepath.Base(alice))
	assert.Positive(t, alone)
	assert.Equal(t, alone, all, "vet runs the commands of PATH for the current user only")
}

// TestAuditAllUsersCapsTheInventoryFilesOfAnotherUser gives nothing for an
// inventory file of another user over the cap, as for a file that vet
// cannot read. The current user reads the file whole.
func TestAuditAllUsersCapsTheInventoryFilesOfAnotherUser(t *testing.T) {
	old := maxInventoryFile
	maxInventoryFile = 64
	t.Cleanup(func() { maxInventoryFile = old })
	sys, root, alice, _ := otherUser(t)
	sys.Scanners = func() ([]inventory.Scanner, error) { return scanners.Build([]string{scanners.KindAITool}) }
	large := `{"mcpServers": {"large": {"command": "x"}}}` + strings.Repeat(" ", 64)
	for _, home := range []string{root, alice} {
		write(t, filepath.Join(home, ".cursor", "mcp.json"), large)
	}
	a := artifactOf(t, New(Options{AllUsers: true}, sys))
	owners := map[string]bool{}
	for _, it := range a.Inventory {
		if it.Name == "large" {
			owners[it.User.Name] = true
		}
	}
	assert.Equal(t, map[string]bool{filepath.Base(root): true}, owners)
}

// TestAuditProjectsSkipsAMachineFolderThatItStartsIn reads a machine
// package folder once, as an endpoint manifest, when --projects names it.
// With the machine packages off, the walk reads it.
func TestAuditProjectsSkipsAMachineFolderThatItStartsIn(t *testing.T) {
	for _, off := range []bool{false, true} {
		t.Run(fmt.Sprintf("machine packages off %v", off), func(t *testing.T) {
			home := machineHome(t, "review")
			site := filepath.Join(home, ".local", "lib", "python3.11", "site-packages")
			write(t, filepath.Join(site, "requests-2.31.0.dist-info", "METADATA"), "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n")
			sys := fakeSystem(home)
			sys.OS = "linux"
			a := artifactOf(t, New(Options{Projects: []string{site}, Packages: model.PackagesInstalled, NoMachinePackages: off}, sys))
			got := includeUnder(t, a, site)
			if off {
				assert.Contains(t, got, "requests-2.31.0.dist-info/METADATA")
			} else {
				assert.Empty(t, got)
			}
		})
	}
}

// TestAuditProjectsReadsNoPackageFileOfACacheThatItStartsIn reads only the
// files of the controls when --projects names a package cache, by its name
// or by a link to it, or a folder in a package cache.
func TestAuditProjectsReadsNoPackageFileOfACacheThatItStartsIn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	cases := []struct {
		name string
		dir  func(home, cache string) string
		want string
	}{
		{"the cache", func(_, cache string) string { return cache }, "x/next.config.mjs"},
		{"a link to the cache", func(home, cache string) string {
			dir := filepath.Join(home, "cached")
			require.NoError(t, os.Symlink(cache, dir))
			return dir
		}, "x/next.config.mjs"},
		{"a folder in the cache", func(_, cache string) string { return filepath.Join(cache, "x") }, "next.config.mjs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := machineHome(t, "review")
			cache := filepath.Join(home, ".cache")
			for _, f := range []string{"x/requirements.txt", "x/package-lock.json", "x/next.config.mjs"} {
				write(t, filepath.Join(cache, filepath.FromSlash(f)), `{"name": "x", "version": "1.0.0"}`)
			}
			dir := tc.dir(home, cache)
			a := artifactOf(t, New(Options{Projects: []string{dir}, Packages: model.PackagesDeclared}, fakeSystem(home)))
			assert.Equal(t, []string{tc.want}, includeUnder(t, a, dir))
		})
	}
}
