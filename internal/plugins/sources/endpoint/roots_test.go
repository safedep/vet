package endpoint

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/model"
)

func noEnv(string) string { return "" }

func envOf(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

// mkdirs makes each folder under base and returns base.
func mkdirs(t *testing.T, base string, dirs ...string) string {
	t.Helper()
	for _, d := range dirs {
		require.NoError(t, os.MkdirAll(filepath.Join(base, filepath.FromSlash(d)), 0o700))
	}
	return base
}

// relRoots returns each root as its kind and its path under base, with "/".
func relRoots(t *testing.T, base string, roots []packageRoot) []string {
	t.Helper()
	out := []string{}
	for _, r := range roots {
		rel, err := filepath.Rel(base, r.path)
		require.NoError(t, err)
		out = append(out, string(r.kind)+" "+filepath.ToSlash(rel))
	}
	return out
}

func TestOSSet(t *testing.T) {
	cases := []struct {
		set  osSet
		want []string
	}{
		{anyOS, []string{"linux", "darwin", "windows", "freebsd"}},
		{unixOS, []string{"linux", "darwin", "freebsd"}},
		{linuxOS, []string{"linux", "freebsd"}},
		{macOS, []string{"darwin"}},
		{windowsOS, []string{"windows"}},
	}
	for _, tc := range cases {
		var got []string
		for _, goos := range []string{"linux", "darwin", "windows", "freebsd"} {
			if tc.set.has(goos) {
				got = append(got, goos)
			}
		}
		assert.Equal(t, tc.want, got)
	}
}

func TestHomeRoots(t *testing.T) {
	home := mkdirs(t, t.TempDir(),
		".npm-global/lib/node_modules",
		".nvm/versions/node/v20.1.0/lib/node_modules",
		".local/lib/python3.11/site-packages",
		"Library/Python/3.9/lib/python/site-packages",
		"AppData/Roaming/Python/Python312/site-packages",
		".local/share/pipx/venvs/black/lib/python3.12/site-packages",
		"Library/Application Support/pipx/venvs/ruff/lib/python3.12/site-packages",
		"pipx/venvs/httpie/Lib/site-packages",
		"AppData/Local/pipx/pipx/venvs/poetry/Lib/site-packages",
		"AppData/Local/Programs/Python/Python312/Lib/site-packages",
		".local/share/uv/tools/ruff/lib/python3.12/site-packages",
		"AppData/Roaming/uv/tools/ruff/Lib/site-packages",
		"go/bin",
		".cargo/bin",
		".gem/ruby/3.2.0",
		".local/share/gem/ruby/3.1.0",
	)
	npm := []string{"endpoint/npm-global .npm-global/lib/node_modules", "endpoint/npm-global .nvm/versions/node/v20.1.0/lib/node_modules"}
	common := []string{"endpoint/go-bin go/bin", "endpoint/cargo-bin .cargo/bin"}
	unixGems := []string{"endpoint/gem-user .gem/ruby/3.2.0", "endpoint/gem-user .local/share/gem/ruby/3.1.0"}
	cases := []struct {
		goos string
		want [][]string
	}{
		{"linux", [][]string{npm, {
			"endpoint/pip-user .local/lib/python3.11/site-packages",
			"endpoint/pipx .local/share/pipx/venvs/black/lib/python3.12/site-packages",
			"endpoint/uv-tool .local/share/uv/tools/ruff/lib/python3.12/site-packages",
		}, common, unixGems}},
		{"darwin", [][]string{npm, {
			"endpoint/pip-user Library/Python/3.9/lib/python/site-packages",
			"endpoint/pipx .local/share/pipx/venvs/black/lib/python3.12/site-packages",
			"endpoint/pipx Library/Application Support/pipx/venvs/ruff/lib/python3.12/site-packages",
			"endpoint/uv-tool .local/share/uv/tools/ruff/lib/python3.12/site-packages",
		}, common, unixGems}},
		{"windows", [][]string{npm, {
			"endpoint/pip-user AppData/Roaming/Python/Python312/site-packages",
			"endpoint/pip-user AppData/Local/Programs/Python/Python312/Lib/site-packages",
			"endpoint/pipx pipx/venvs/httpie/Lib/site-packages",
			"endpoint/pipx AppData/Local/pipx/pipx/venvs/poetry/Lib/site-packages",
			"endpoint/uv-tool AppData/Roaming/uv/tools/ruff/Lib/site-packages",
		}, common}},
	}
	for _, tc := range cases {
		t.Run(tc.goos, func(t *testing.T) {
			var want []string
			for _, w := range tc.want {
				want = append(want, w...)
			}
			assert.ElementsMatch(t, want, relRoots(t, home, homeRoots(tc.goos, userHome{path: home, current: true}, noEnv)))
		})
	}
}

func TestEnvRoots(t *testing.T) {
	base := mkdirs(t, t.TempDir(), "gobin", "gopath1/bin", "gopath2/bin", "cargo/bin", "gems", "pipx/venvs/black/lib/python3.12/site-packages",
		"pipxwin/venvs/black/Lib/site-packages", "prefix/lib/node_modules", "winprefix/node_modules")
	at := func(p string) string { return filepath.Join(base, p) }
	cases := []struct {
		name string
		goos string
		vars map[string]string
		want []string
	}{
		{"none", "linux", nil, []string{}},
		{"go", "linux", map[string]string{
			"GOBIN": at("gobin"), "GOPATH": at("gopath1") + string(os.PathListSeparator) + at("gopath2"),
		}, []string{"endpoint/go-bin gobin", "endpoint/go-bin gopath1/bin", "endpoint/go-bin gopath2/bin"}},
		{"cargo and gems", "linux", map[string]string{"CARGO_HOME": at("cargo"), "GEM_HOME": at("gems")}, []string{"endpoint/cargo-bin cargo/bin", "endpoint/gem-user gems"}},
		{"pipx", "linux", map[string]string{"PIPX_HOME": at("pipx")}, []string{"endpoint/pipx pipx/venvs/black/lib/python3.12/site-packages"}},
		{"pipx on windows", "windows", map[string]string{"PIPX_HOME": at("pipxwin")}, []string{"endpoint/pipx pipxwin/venvs/black/Lib/site-packages"}},
		{"npm prefix", "linux", map[string]string{"NPM_CONFIG_PREFIX": at("prefix")}, []string{"endpoint/npm-global prefix/lib/node_modules"}},
		{"npm prefix in lower case", "linux", map[string]string{"npm_config_prefix": at("prefix")}, []string{"endpoint/npm-global prefix/lib/node_modules"}},
		{"npm prefix on windows", "windows", map[string]string{"NPM_CONFIG_PREFIX": at("winprefix")}, []string{"endpoint/npm-global winprefix/node_modules"}},
		{"relative npm prefix", "linux", map[string]string{"NPM_CONFIG_PREFIX": "prefix"}, []string{}},
		{"missing folder", "linux", map[string]string{"GOBIN": at("missing")}, []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, relRoots(t, base, envRoots(tc.goos, envOf(tc.vars))))
		})
	}
}

func TestPathRoots(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	base := mkdirs(t, t.TempDir(),
		"opt/node22/bin", "opt/node22/lib/node_modules/npm/bin",
		"usr/local/bin", "usr/local/lib/node_modules",
		"brew/bin", "brew/lib/node_modules", "brew/Cellar/node/22/bin", "brew/Cellar/node/22/lib/node_modules",
		"win/nodejs/node_modules", "win/roaming/npm/node_modules",
		"empty/bin", "dirnode/bin/node", "dirnode/lib/node_modules",
	)
	write(t, filepath.Join(base, "opt/node22/bin/node"), "ELF")
	write(t, filepath.Join(base, "opt/node22/lib/node_modules/npm/bin/npm-cli.js"), "x")
	require.NoError(t, os.Symlink("../lib/node_modules/npm/bin/npm-cli.js", filepath.Join(base, "opt/node22/bin/npm")))
	require.NoError(t, os.Symlink(filepath.Join(base, "opt/node22/lib/node_modules/npm/bin/npm-cli.js"), filepath.Join(base, "usr/local/bin/npm")))
	write(t, filepath.Join(base, "brew/Cellar/node/22/bin/node"), "ELF")
	require.NoError(t, os.Symlink("../Cellar/node/22/bin/node", filepath.Join(base, "brew/bin/node")))
	write(t, filepath.Join(base, "win/nodejs/node.exe"), "MZ")
	write(t, filepath.Join(base, "win/roaming/npm/npm.cmd"), "@echo off")
	write(t, filepath.Join(base, "empty/bin/node"), "ELF")
	at := func(p string) string { return filepath.Join(base, p) }
	list := func(dirs ...string) string { return strings.Join(dirs, string(os.PathListSeparator)) }
	cases := []struct {
		name string
		goos string
		path string
		want []string
	}{
		{"node and npm of one install", "linux", at("opt/node22/bin"), []string{
			"endpoint/npm-global opt/node22/lib/node_modules",
			"endpoint/npm-global opt/node22/lib/node_modules",
			"endpoint/npm-global opt/node22/lib/node_modules",
		}},
		{"npm links into another install", "linux", at("usr/local/bin"), []string{
			"endpoint/npm-global usr/local/lib/node_modules",
			"endpoint/npm-global opt/node22/lib/node_modules",
		}},
		{"a linked node gives the folder of the link and of the target", "darwin", at("brew/bin"), []string{
			"endpoint/npm-global brew/lib/node_modules",
			"endpoint/npm-global brew/Cellar/node/22/lib/node_modules",
		}},
		{"windows", "windows", list(at("win/nodejs"), at("win/roaming/npm")), []string{
			"endpoint/npm-global win/nodejs/node_modules",
			"endpoint/npm-global win/roaming/npm/node_modules",
		}},
		{"no global folder", "linux", at("empty/bin"), []string{}},
		{"a folder in place of the command", "linux", at("dirnode/bin"), []string{}},
		{"a relative entry is not read", "linux", "bin", []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, relRoots(t, base, pathRoots(tc.goos, tc.path)))
		})
	}
}

func TestNPMRCPrefix(t *testing.T) {
	cases := []struct {
		name  string
		npmrc string
		vars  map[string]string
		want  string
	}{
		{"no file", "", nil, ""},
		{"absolute", "registry=https://registry.npmjs.org/\nprefix=ABS/opt/npm\n", nil, "ABS/opt/npm"},
		{"spaces and quotes", "prefix = \"ABS/opt/npm\"\n", nil, "ABS/opt/npm"},
		{"tilde", "prefix=~/.npm-packages\n", nil, "HOME/.npm-packages"},
		{"variable", "prefix=${NPM_HOME}/global\n", map[string]string{"NPM_HOME": "ABS/srv/npm"}, "ABS/srv/npm/global"},
		{"comment", "# prefix=ABS/opt/npm\n; prefix=ABS/opt/other\n", nil, ""},
		{"relative", "prefix=npm\n", nil, ""},
		{"last wins", "prefix=ABS/a\nprefix=ABS/b\n", nil, "ABS/b"},
		{"a long line", "prefix=ABS/a\n_authToken=" + strings.Repeat("x", 512<<10) + "\nprefix=ABS/b\n", nil, "ABS/b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, abs := t.TempDir(), filepath.ToSlash(t.TempDir())
			put := func(s string) string { return strings.ReplaceAll(s, "ABS", abs) }
			if tc.npmrc != "" {
				write(t, filepath.Join(home, ".npmrc"), put(tc.npmrc))
			}
			vars := map[string]string{}
			for k, v := range tc.vars {
				vars[k] = put(v)
			}
			want := put(tc.want)
			if rest, ok := strings.CutPrefix(want, "HOME/"); ok {
				want = filepath.Join(home, rest)
			}
			assert.Equal(t, filepath.FromSlash(want), npmrcPrefix(runtime.GOOS, userHome{path: home, current: true}, envOf(vars)))
		})
	}
}

// TestNPMRCPrefixOfAnotherUser expands the .npmrc of another home with the
// folders of that home, never with the variables of the process.
func TestNPMRCPrefixOfAnotherUser(t *testing.T) {
	abs := filepath.ToSlash(t.TempDir())
	process := envOf(map[string]string{"HOME": abs + "/root", "USERPROFILE": abs + "/root", "NPM_HOME": abs + "/srv/npm", "APPDATA": abs + "/root/AppData/Roaming"})
	cases := []struct {
		name    string
		goos    string
		npmrc   string
		current bool
		want    string
	}{
		{"HOME is the home of the user", "linux", "prefix=${HOME}/.npm-packages\n", false, "HOME/.npm-packages"},
		{"USERPROFILE is the home of the user", "windows", "prefix=${USERPROFILE}/npm\n", false, "HOME/npm"},
		{"APPDATA is the roaming folder of the user", "windows", "prefix=${APPDATA}/npm\n", false, "HOME/AppData/Roaming/npm"},
		{"another variable of another user", "linux", "prefix=${NPM_HOME}/global\n", false, ""},
		{"another variable of the current user", "linux", "prefix=${NPM_HOME}/global\n", true, "ABS/srv/npm/global"},
		{"an empty variable", "linux", "prefix=${UNSET}/opt/x\n", true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			write(t, filepath.Join(home, ".npmrc"), tc.npmrc)
			want := strings.ReplaceAll(tc.want, "ABS", abs)
			if rest, ok := strings.CutPrefix(want, "HOME/"); ok {
				want = filepath.Join(home, filepath.FromSlash(rest))
			}
			assert.Equal(t, filepath.FromSlash(want), npmrcPrefix(tc.goos, userHome{path: home, current: tc.current}, process))
		})
	}
}

// TestReadFile refuses a file that is not a regular file or that is too
// large, so that the .npmrc or a package.json of a user cannot stop or
// flood an audit of every user.
func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "small"), "prefix=x\n")
	write(t, filepath.Join(dir, "large"), strings.Repeat("x", 21))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "folder"), 0o700))
	cases := []struct {
		name string
		file string
		err  string
	}{
		{"regular", "small", ""},
		{"too large", "large", "more than 20 bytes"},
		{"folder", "folder", "not a regular file"},
	}
	if runtime.GOOS != "windows" {
		require.NoError(t, mkfifo(filepath.Join(dir, "fifo")))
		require.NoError(t, os.Symlink("/dev/zero", filepath.Join(dir, "zero")))
		cases = append(cases, []struct {
			name string
			file string
			err  string
		}{{"fifo", "fifo", "not a regular file"}, {"link to a device", "zero", "not a regular file"}}...)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := readFile(folderFS(dir), tc.file, 20)
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "prefix=x\n", string(data))
		})
	}
}

// TestFencedFS keeps each read inside the folder: a link inside works, and
// a link out is refused at the open.
func TestFencedFS(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	base := t.TempDir()
	home, secret := filepath.Join(base, "alice"), filepath.Join(base, "root")
	write(t, filepath.Join(home, "dotfiles", "npmrc"), "prefix=in\n")
	write(t, filepath.Join(secret, "npmrc"), "prefix=out\n")
	require.NoError(t, os.Symlink(filepath.Join("dotfiles", "npmrc"), filepath.Join(home, ".npmrc")))
	require.NoError(t, os.Symlink(filepath.Join(secret, "npmrc"), filepath.Join(home, ".out")))
	g := fencedFS(home)

	data, err := readFile(g, ".npmrc", maxConfigFile)
	require.NoError(t, err)
	assert.Equal(t, "prefix=in\n", string(data), "a link inside the home works")
	_, err = readFile(g, ".out", maxConfigFile)
	assert.Error(t, err, "a link out of the home is refused")
	_, err = fs.Stat(g, ".out")
	assert.Error(t, err)
	data, err = readFile(folderFS(home), ".out", maxConfigFile)
	require.NoError(t, err, "the current user follows each link")
	assert.Equal(t, "prefix=out\n", string(data))
}

func TestHomeRootsReadTheNPMRCPrefix(t *testing.T) {
	home := mkdirs(t, t.TempDir(), ".npm-packages/lib/node_modules")
	write(t, filepath.Join(home, ".npmrc"), "prefix=~/.npm-packages\n")
	assert.Equal(t, []string{"endpoint/npm-global .npm-packages/lib/node_modules"},
		relRoots(t, home, homeRoots("linux", userHome{path: home, current: true}, noEnv)))
}

// TestHomeRootsOfAnotherUserStayInTheHome drops a folder of another user
// whose real path leaves the home directory, such as an .npmrc prefix or a
// link to a folder of root.
func TestHomeRootsOfAnotherUserStayInTheHome(t *testing.T) {
	base := mkdirs(t, t.TempDir(), "alice", "root/.npm-packages/lib/node_modules", "root/go/bin", "alice/.mine/lib/node_modules")
	alice := filepath.Join(base, "alice")
	write(t, filepath.Join(alice, ".npmrc"), "prefix="+filepath.Join(base, "root", ".npm-packages")+"\n")
	if err := os.Symlink(filepath.Join(base, "root", "go"), filepath.Join(alice, "go")); err != nil {
		t.Skip("no symbolic links")
	}
	assert.Empty(t, homeRoots("linux", userHome{path: alice}, noEnv), "root reads no folder of root for alice")
	assert.Len(t, homeRoots("linux", userHome{path: alice, current: true}, noEnv), 2, "the current user reads its own links and prefix")

	write(t, filepath.Join(alice, ".npmrc"), "prefix=~/.mine\n")
	assert.Equal(t, []string{"endpoint/npm-global alice/.mine/lib/node_modules"}, relRoots(t, base, homeRoots("linux", userHome{path: alice}, noEnv)))
}

// TestHomeRootsOfAnotherUserKeepTheRealPathOfASystemFolder keeps a folder
// of another user that links to a machine-wide npm folder by its real path.
// A link that the user changes after the check then cannot move the read.
func TestHomeRootsOfAnotherUserKeepTheRealPathOfASystemFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	base := t.TempDir()
	pf, alice, private := filepath.Join(base, "pf"), filepath.Join(base, "alice"), filepath.Join(base, "private")
	system := filepath.Join(pf, "nodejs", "node_modules")
	write(t, filepath.Join(system, "sys", "package.json"), `{"name": "sys", "version": "1.0.0"}`)
	write(t, filepath.Join(private, "secret", "package.json"), `{"name": "secret", "version": "1.0.0"}`)
	alias := filepath.Join(alice, "AppData", "Roaming", "npm", "node_modules")
	require.NoError(t, os.MkdirAll(filepath.Dir(alias), 0o700))
	require.NoError(t, os.Symlink(system, alias))

	roots := homeRoots("windows", userHome{path: alice}, envOf(map[string]string{"ProgramFiles": pf}))
	require.Len(t, roots, 1)
	assert.Equal(t, realPath(system), roots[0].path, "vet reads the machine-wide folder by its real path")
	assert.True(t, roots[0].fence.none())

	require.NoError(t, os.Remove(alias))
	require.NoError(t, os.Symlink(private, alias))
	ms, err := machinePackages(context.Background(), roots)
	require.NoError(t, err)
	var names []string
	for _, m := range ms {
		for _, p := range m.Packages {
			names = append(names, p.ID.RawName())
		}
	}
	assert.Equal(t, []string{"sys"}, names, "a link that alice changes after the check takes no read")
}

// TestMachinePackagesStopsWhenTheAuditEnds returns the error of an audit
// that ends while vet reads the global npm folders.
func TestMachinePackagesStopsWhenTheAuditEnds(t *testing.T) {
	home := machineHome(t, "review")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ms, err := machinePackages(ctx, []packageRoot{{kind: npmGlobal, path: filepath.Join(home, ".npm-global", "lib", "node_modules")}})
	assert.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, ms)
}

// TestHomeRootsWithAGlobCharacter reads the folders of a home directory
// whose name holds a glob character.
func TestHomeRootsWithAGlobCharacter(t *testing.T) {
	name := "a[b]"
	if runtime.GOOS != "windows" {
		// Windows refuses * and ? in a file name.
		name += "*?"
	}
	home := mkdirs(t, filepath.Join(t.TempDir(), name), ".npm-global/lib/node_modules", "go/bin")
	assert.ElementsMatch(t, []string{"endpoint/npm-global .npm-global/lib/node_modules", "endpoint/go-bin go/bin"},
		relRoots(t, home, homeRoots("linux", userHome{path: home, current: true}, noEnv)))
	assert.Equal(t, []string{"endpoint/go-bin go/bin"}, relRoots(t, home, envRoots("linux", envOf(map[string]string{"GOBIN": filepath.Join(home, "go", "bin")}))))
}

func TestSystemRootsOnWindows(t *testing.T) {
	pf := mkdirs(t, t.TempDir(), "nodejs/node_modules", "Python312/Lib/site-packages")
	got := relRoots(t, pf, systemRoots("windows", envOf(map[string]string{"ProgramFiles": pf})))
	assert.Equal(t, []string{"endpoint/npm-global nodejs/node_modules", "endpoint/pip-system Python312/Lib/site-packages"}, got)
	assert.Empty(t, systemRoots("windows", noEnv), "an empty variable names no folder")
}

func TestSystemPatternsOfEachOS(t *testing.T) {
	kinds := func(goos string) []rootKind {
		var out []rootKind
		for _, p := range systemPatterns {
			if p.os.has(goos) && !slices.Contains(out, p.kind) {
				out = append(out, p.kind)
			}
		}
		return out
	}
	assert.Equal(t, []rootKind{npmGlobal, pipSystem, gemSystem}, kinds("linux"))
	assert.Equal(t, []rootKind{npmGlobal, pipSystem, gemSystem}, kinds("darwin"))
	assert.Equal(t, []rootKind{npmGlobal, pipSystem}, kinds("windows"))
	for _, p := range systemPatterns {
		assert.Contains(t, []string{"/", "$"}, p.base[:1], "a machine-wide folder is absolute: %s", p.base)
	}
	var mac []string
	for _, p := range systemPatterns {
		if p.kind == pipSystem && p.os.has("darwin") {
			mac = append(mac, p.base+"/"+p.glob)
		}
	}
	assert.Contains(t, mac, "/usr/local/lib/python3*/site-packages", "the Python of Homebrew on Intel")
}

func TestDedupe(t *testing.T) {
	base := mkdirs(t, t.TempDir(), "real")
	link := filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(base, "real"), link); err != nil {
		t.Skip("no symbolic links")
	}
	got := dedupe([]packageRoot{
		{kind: gemUser, path: filepath.Join(base, "real")}, {kind: npmGlobal, path: link}, {kind: gemSystem, path: filepath.Join(base, "real") + string(filepath.Separator)},
	})
	assert.Equal(t, []string{"endpoint/gem-user real"}, relRoots(t, base, got), "one folder gives one manifest, of the first kind")
}

// TestMachinePackages reads the installed packages of a home directory with
// the installed extractors, whatever the package selection of the
// --projects folders. A folder of distributions gives one endpoint
// manifest, and each binary of a folder of binaries gives its own, with the
// ecosystem of the binary.
func TestMachinePackages(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the layout is the one of Linux")
	}
	home := machineHome(t, "review")
	site := filepath.Join(home, ".local", "lib", "python3.11", "site-packages")
	write(t, filepath.Join(site, "requests-2.31.0.dist-info", "METADATA"), "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n")
	write(t, filepath.Join(site, "requests", "__init__.py"), "")
	venv := filepath.Join(home, ".local", "share", "pipx", "venvs", "black", "lib", "python3.12", "site-packages")
	write(t, filepath.Join(venv, "black-24.1.0.dist-info", "METADATA"), "Metadata-Version: 2.1\nName: black\nVersion: 24.1.0\n")
	exe, err := os.Executable()
	require.NoError(t, err)
	bin := filepath.Join(home, "go", "bin")
	require.NoError(t, os.MkdirAll(bin, 0o700))
	require.NoError(t, os.Symlink(exe, filepath.Join(bin, "tool")))
	require.NoError(t, os.Symlink(exe, filepath.Join(bin, "other")))
	cargo := filepath.Join(home, ".cargo", "bin")
	require.NoError(t, os.MkdirAll(cargo, 0o700))
	require.NoError(t, os.Symlink(exe, filepath.Join(cargo, "gotool")))

	sys := fakeSystem(home)
	sys.OS = "linux"
	for _, p := range []model.Packages{"", model.PackagesDeclared} {
		a := artifactOf(t, New(Options{Packages: p}, sys))
		byPath := map[string]*model.Manifest{}
		for _, m := range a.Manifests {
			byPath[m.Path] = m
		}
		ids := func(path string) []string {
			m := byPath[path]
			require.NotNil(t, m, path)
			assert.Equal(t, model.ManifestKindEndpoint, m.Kind)
			var out []string
			for _, p := range m.Packages {
				out = append(out, p.ID.PURL())
			}
			return out
		}
		assert.Equal(t, []string{"pkg:pypi/requests@2.31.0"}, ids(site))
		assert.Equal(t, "endpoint/pip-user", byPath[site].Extractor)
		assert.Equal(t, []string{"pkg:pypi/black@24.1.0"}, ids(venv))
		assert.Equal(t, "endpoint/pipx", byPath[venv].Extractor)
		for _, name := range []string{"tool", "other"} {
			tool := filepath.Join(bin, name)
			assert.Contains(t, ids(tool), "pkg:golang/stdlib@"+goVersion(t), "a Go binary gives its modules")
			assert.Equal(t, model.EcosystemGo, byPath[tool].Ecosystem)
			assert.Equal(t, "endpoint/go-bin", byPath[tool].Extractor)
		}
		assert.Nil(t, byPath[bin], "a finding names the binary, not the folder")
		gotool := filepath.Join(cargo, "gotool")
		assert.Contains(t, ids(gotool), "pkg:golang/stdlib@"+goVersion(t))
		assert.Equal(t, model.EcosystemGo, byPath[gotool].Ecosystem, "the ecosystem is that of the binary")
		assert.Equal(t, "endpoint/cargo-bin", byPath[gotool].Extractor)
	}
}

func goVersion(t *testing.T) string {
	t.Helper()
	v, ok := strings.CutPrefix(runtime.Version(), "go")
	require.True(t, ok, v)
	return v
}

func TestAuditReadsTheNPMOfPath(t *testing.T) {
	home := machineHome(t, "review")
	prefix := t.TempDir()
	write(t, filepath.Join(prefix, "bin", "node"), "ELF")
	write(t, filepath.Join(prefix, "lib", "node_modules", "@anthropic-ai", "claude-code", "package.json"), `{"name": "@anthropic-ai/claude-code", "version": "2.1.0"}`)
	cli := filepath.Join(prefix, "lib", "node_modules", "npm", "lib", "cli.js")
	write(t, cli, "module.exports = require('./npm')\n")
	write(t, filepath.Join(prefix, "lib", "node_modules", "npm", "package.json"), `{"name": "npm", "version": "10.0.0"}`)
	sys := fakeSystem(home)
	sys.OS = "linux"
	sys.Getenv = envOf(map[string]string{"PATH": filepath.Join(prefix, "bin")})

	a := artifactOf(t, New(Options{}, sys))
	root := filepath.Join(prefix, "lib", "node_modules")
	var found *model.Manifest
	for _, m := range a.Manifests {
		if m.Path == root {
			found = m
		}
	}
	require.NotNil(t, found, "the node on PATH names a global npm folder")
	assert.Equal(t, "endpoint/npm-global", found.Extractor)
	var ids []string
	for _, p := range found.Packages {
		ids = append(ids, p.ID.PURL())
	}
	assert.Equal(t, []string{"pkg:npm/%40anthropic-ai/claude-code@2.1.0", "pkg:npm/npm@10.0.0"}, ids)
	rel, err := filepath.Rel(a.Path, cli)
	require.NoError(t, err)
	assert.Contains(t, a.Include, filepath.ToSlash(rel), "vet checks the npm entry scripts of the folder")
}

func TestNPMBinRoot(t *testing.T) {
	cases := []struct {
		name string
		goos string
		bin  string
		want string
	}{
		{"node of a prefix", "linux", "/opt/node22/bin/node", "/opt/node22/lib/node_modules"},
		{"npm of a global install", "linux", "/usr/local/lib/node_modules/npm/bin/npm-cli.js", "/usr/local/lib/node_modules"},
		{"npm of a project", "linux", "/home/a/app/node_modules/npm/bin/npm-cli.js", ""},
		{"another package of a global install", "linux", "/usr/local/lib/node_modules/tool/bin/npm", ""},
		{"a command out of a bin folder", "linux", "/opt/tools/node", ""},
		{"node on Windows", "windows", "C:/Program Files/nodejs/node.exe", "C:/Program Files/nodejs/node_modules"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := npmBinRoot(tc.goos, filepath.FromSlash(tc.bin))
			assert.Equal(t, tc.want != "", ok)
			assert.Equal(t, filepath.FromSlash(tc.want), got)
		})
	}
}

// TestPathRootsSkipTheBinOfAProject reads no global npm folder from the
// node_modules/.bin of a project, which npm puts on PATH for a script.
func TestPathRootsSkipTheBinOfAProject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes symbolic links")
	}
	app := mkdirs(t, t.TempDir(), "node_modules/.bin", "node_modules/npm/bin", "node_modules/left-pad")
	write(t, filepath.Join(app, "node_modules", "npm", "bin", "npm-cli.js"), "x")
	require.NoError(t, os.Symlink("../npm/bin/npm-cli.js", filepath.Join(app, "node_modules", ".bin", "npm")))
	assert.Empty(t, pathRoots("linux", filepath.Join(app, "node_modules", ".bin")))

	other := mkdirs(t, t.TempDir(), "bin")
	require.NoError(t, os.Symlink(filepath.Join(app, "node_modules", "npm", "bin", "npm-cli.js"), filepath.Join(other, "bin", "npm")))
	assert.Empty(t, pathRoots("linux", filepath.Join(other, "bin")), "a link to the npm of a project names no global folder")
}
