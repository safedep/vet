package endpoint

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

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
		Hostname:    func() (string, error) { return "Build-Host", nil },
		Home:        func() (string, error) { return home, nil },
		Homes:       func() ([]string, error) { return append([]string{home}, others...), nil },
		Privileged:  func() bool { return true },
		OS:          runtime.GOOS,
		Getenv:      func(string) string { return "" },
		SystemRoots: func() []packageRoot { return nil },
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
	global := t.TempDir()
	write(t, filepath.Join(global, "npm", "package.json"), `{"name": "npm", "version": "10.0.0"}`)
	sys.SystemRoots = func() []packageRoot { return []packageRoot{{npmGlobal, global}} }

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
	sys.SystemRoots = func() []packageRoot {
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
	prefix := under(t, a, dir)
	var got []string
	for _, f := range a.Include {
		if rel, ok := strings.CutPrefix(f, prefix); ok {
			got = append(got, rel)
		}
	}
	return got
}

// TestAuditProjectsDefaultReadsTheControlFilesOnly pins the files that an
// audit with no --packages reads: the same files as before --packages came.
// The engine reads them with the declared extractors, so a package.json
// with no lockfile next to it still gives its declared packages.
func TestAuditProjectsDefaultReadsTheControlFilesOnly(t *testing.T) {
	home := machineHome(t, "review")
	code := filepath.Join(home, "code")
	for _, f := range projectTree {
		write(t, filepath.Join(code, filepath.FromSlash(f)), `{"name": "x", "version": "1.0.0"}`)
	}
	a := artifactOf(t, New(Options{Projects: []string{code}}, fakeSystem(home)))
	assert.ElementsMatch(t, []string{
		"app/package.json", "app/next.config.mjs", "go/pkg/mod/example.com/x@v1.0.0/next.config.js",
	}, includeUnder(t, a, code))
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
		packages model.Packages
		want     [][]string
	}{
		{model.PackagesDeclared, [][]string{controls, declared}},
		{model.PackagesInstalled, [][]string{controls, installed}},
		{model.PackagesAll, [][]string{controls, declared, installed}},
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
		"the package cap holds apart from the cap of the control files")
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
