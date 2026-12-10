package endpoint

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/safedep/dry/log"
)

// rootKind is a kind of folder that holds installed packages. It names the
// manifest of each folder of the kind, as endpoint/pip-user.
type rootKind string

const (
	npmGlobal rootKind = "endpoint/npm-global"
	pipUser   rootKind = "endpoint/pip-user"
	pipx      rootKind = "endpoint/pipx"
	pipSystem rootKind = "endpoint/pip-system"
	goBin     rootKind = "endpoint/go-bin"
	cargoBin  rootKind = "endpoint/cargo-bin"
	gemUser   rootKind = "endpoint/gem-user"
	gemSystem rootKind = "endpoint/gem-system"
)

// pythonFiles are the metadata files of the distributions in a
// site-packages folder.
var pythonFiles = []string{"*.dist-info/METADATA", "*.egg-info/PKG-INFO", "*.egg-info", "*.egg", "*.egg/EGG-INFO/PKG-INFO"}

// kindFiles are the globs, relative to a folder of each kind, of the files
// that the installed extractors read. The global npm folders have their own
// reader, globalPackages.
var kindFiles = map[rootKind][]string{
	pipUser:   pythonFiles,
	pipx:      pythonFiles,
	pipSystem: pythonFiles,
	goBin:     {"*"},
	cargoBin:  {"*"},
	gemUser:   {"cache/*.gem"},
	gemSystem: {"cache/*.gem"},
}

// packageRoot is one folder of installed packages on the machine.
type packageRoot struct {
	kind rootKind
	path string
}

// osSet is the operating systems that a folder pattern applies to.
type osSet int

const (
	anyOS osSet = iota
	// unixOS is each OS but Windows.
	unixOS
	// linuxOS is each OS but Windows and macOS, such as Linux and FreeBSD.
	linuxOS
	macOS
	windowsOS
)

func (s osSet) has(goos string) bool {
	switch s {
	case unixOS:
		return goos != "windows"
	case linuxOS:
		return goos != "windows" && goos != "darwin"
	case macOS:
		return goos == "darwin"
	case windowsOS:
		return goos == "windows"
	}
	return true
}

// rootPattern is a glob of folders of installed packages, with "/".
type rootPattern struct {
	kind rootKind
	os   osSet
	glob string
}

// homePatterns are the folders of installed packages under a home
// directory. The npm folders apply to each OS, as they did before the other
// kinds came.
var homePatterns = []rootPattern{
	{npmGlobal, anyOS, ".npm-global/lib/node_modules"},
	{npmGlobal, anyOS, "AppData/Roaming/npm/node_modules"},
	{npmGlobal, anyOS, ".nvm/versions/node/*/lib/node_modules"},
	{npmGlobal, anyOS, ".volta/tools/image/node/*/lib/node_modules"},
	{npmGlobal, anyOS, ".local/share/fnm/node-versions/*/installation/lib/node_modules"},
	{npmGlobal, anyOS, "Library/Application Support/fnm/node-versions/*/installation/lib/node_modules"},
	{npmGlobal, anyOS, ".asdf/installs/nodejs/*/lib/node_modules"},
	{npmGlobal, anyOS, ".local/share/mise/installs/node/*/lib/node_modules"},
	{pipUser, linuxOS, ".local/lib/python*/site-packages"},
	{pipUser, macOS, "Library/Python/*/lib/python/site-packages"},
	{pipUser, windowsOS, "AppData/Roaming/Python/Python*/site-packages"},
	{pipx, unixOS, ".local/share/pipx/venvs/*/lib/python*/site-packages"},
	{pipx, unixOS, ".local/pipx/venvs/*/lib/python*/site-packages"},
	{pipx, macOS, "Library/Application Support/pipx/venvs/*/lib/python*/site-packages"},
	{pipx, windowsOS, "pipx/venvs/*/Lib/site-packages"},
	{pipx, windowsOS, ".local/pipx/venvs/*/Lib/site-packages"},
	{goBin, anyOS, "go/bin"},
	{cargoBin, anyOS, ".cargo/bin"},
	{gemUser, unixOS, ".gem/ruby/*"},
	{gemUser, unixOS, ".local/share/gem/ruby/*"},
}

// systemPatterns are the machine-wide folders of installed packages. vet
// reads them with --all-users only. ${NAME} is a variable of the process.
// The Python and Ruby folders of the OS package manager stay out: they
// hold the packages of the distribution, not what a user installed.
var systemPatterns = []rootPattern{
	{npmGlobal, unixOS, "/usr/local/lib/node_modules"},
	{npmGlobal, unixOS, "/usr/lib/node_modules"},
	{npmGlobal, unixOS, "/opt/homebrew/lib/node_modules"},
	{npmGlobal, windowsOS, "${ProgramFiles}/nodejs/node_modules"},
	{pipSystem, linuxOS, "/usr/local/lib/python3*/site-packages"},
	{pipSystem, linuxOS, "/usr/local/lib/python3*/dist-packages"},
	{pipSystem, macOS, "/Library/Python/*/site-packages"},
	{pipSystem, macOS, "/opt/homebrew/lib/python3*/site-packages"},
	{pipSystem, windowsOS, "${ProgramFiles}/Python3*/Lib/site-packages"},
	{gemSystem, linuxOS, "/var/lib/gems/*"},
	{gemSystem, macOS, "/opt/homebrew/lib/ruby/gems/*"},
}

// homeRoots returns the folders of installed packages of one home
// directory: the patterns of the OS and the npm prefix of its .npmrc.
func homeRoots(goos, home string, getenv func(string) string) []packageRoot {
	var out []packageRoot
	for _, p := range homePatterns {
		if p.os.has(goos) {
			out = append(out, glob(p.kind, filepath.Join(home, filepath.FromSlash(p.glob)))...)
		}
	}
	if prefix := npmrcPrefix(home, getenv); prefix != "" {
		out = append(out, folder(npmGlobal, npmPrefixRoot(goos, prefix))...)
	}
	return out
}

// systemRoots returns the machine-wide folders of installed packages.
func systemRoots(goos string, getenv func(string) string) []packageRoot {
	var out []packageRoot
	for _, p := range systemPatterns {
		if !p.os.has(goos) {
			continue
		}
		if g, ok := expand(p.glob, getenv); ok {
			out = append(out, glob(p.kind, filepath.FromSlash(g))...)
		}
	}
	return out
}

// envRoots returns the folders of installed packages that the variables of
// the process name. They belong to the user that runs vet.
func envRoots(goos string, getenv func(string) string) []packageRoot {
	var out []packageRoot
	add := func(kind rootKind, parts ...string) {
		out = append(out, glob(kind, filepath.Join(parts...))...)
	}
	if v := getenv("GOBIN"); v != "" {
		add(goBin, v)
	}
	for _, p := range filepath.SplitList(getenv("GOPATH")) {
		if p != "" {
			add(goBin, p, "bin")
		}
	}
	if v := getenv("CARGO_HOME"); v != "" {
		add(cargoBin, v, "bin")
	}
	if v := getenv("GEM_HOME"); v != "" {
		add(gemUser, v)
	}
	if v := getenv("PIPX_HOME"); v != "" {
		if goos == "windows" {
			add(pipx, v, "venvs", "*", "Lib", "site-packages")
		} else {
			add(pipx, v, "venvs", "*", "lib", "python*", "site-packages")
		}
	}
	// npm reads its config variables with no regard to case.
	for _, name := range []string{"NPM_CONFIG_PREFIX", "npm_config_prefix"} {
		if v := getenv(name); v != "" && filepath.IsAbs(v) {
			out = append(out, folder(npmGlobal, npmPrefixRoot(goos, v))...)
		}
	}
	return out
}

// pathRoots returns the global npm folders of the node and npm commands on
// PATH. vet follows the links of each command to find its install, and
// runs no command. /opt/node22/bin/node gives /opt/node22/lib/node_modules.
func pathRoots(goos, path string) []packageRoot {
	names := []string{"node", "npm"}
	if goos == "windows" {
		names = []string{"node.exe", "npm.cmd"}
	}
	var out []packageRoot
	for _, dir := range filepath.SplitList(path) {
		// A relative entry names a folder of the current directory, which
		// is not an install.
		if !filepath.IsAbs(dir) {
			continue
		}
		for _, name := range names {
			bin := filepath.Join(dir, name)
			if _, err := os.Stat(bin); err != nil {
				continue
			}
			out = append(out, folder(npmGlobal, npmBinRoot(goos, bin))...)
			if real, err := filepath.EvalSymlinks(bin); err == nil && real != bin {
				out = append(out, folder(npmGlobal, npmBinRoot(goos, real))...)
			}
		}
	}
	return out
}

// npmBinRoot returns the global npm folder of a node or npm command. The
// npm command of a Unix install links to node_modules/npm/bin/npm-cli.js.
func npmBinRoot(goos, bin string) string {
	slash := filepath.ToSlash(bin)
	if i := strings.LastIndex(slash, "/node_modules/"); i >= 0 {
		return filepath.FromSlash(slash[:i+len("/node_modules")])
	}
	if goos == "windows" {
		return npmPrefixRoot(goos, filepath.Dir(bin))
	}
	return npmPrefixRoot(goos, filepath.Dir(filepath.Dir(bin)))
}

// npmPrefixRoot returns the global npm folder of an npm prefix:
// PREFIX/lib/node_modules, or PREFIX\node_modules on Windows.
func npmPrefixRoot(goos, prefix string) string {
	if goos == "windows" {
		return filepath.Join(prefix, "node_modules")
	}
	return filepath.Join(prefix, "lib", "node_modules")
}

// npmrcVar is a variable in an .npmrc value, as ${HOME}.
var npmrcVar = regexp.MustCompile(`\$\{([^}]+)\}`)

// npmrcPrefix returns the absolute prefix key of the .npmrc of a home
// directory, or "". npm puts ${NAME} variables in a value, and vet puts a
// leading ~ to the home directory.
func npmrcPrefix(home string, getenv func(string) string) string {
	data, err := os.ReadFile(filepath.Join(home, ".npmrc"))
	if err != nil {
		return ""
	}
	var prefix string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(key) == "prefix" {
			prefix = strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	if err := sc.Err(); err != nil {
		log.Debugf("endpoint: read %s/.npmrc: %v", home, err)
	}
	prefix = npmrcVar.ReplaceAllStringFunc(prefix, func(v string) string { return getenv(v[2 : len(v)-1]) })
	if rest, ok := strings.CutPrefix(prefix, "~"); ok && (rest == "" || rest[0] == '/' || rest[0] == '\\') {
		prefix = home + rest
	}
	if !filepath.IsAbs(prefix) {
		return ""
	}
	return filepath.Clean(prefix)
}

// expand puts the variables of the process in a pattern. It returns false
// when a variable is empty, so that a pattern never names a folder of the
// root of the file system by mistake.
func expand(pattern string, getenv func(string) string) (string, bool) {
	ok := true
	out := os.Expand(pattern, func(name string) string {
		v := getenv(name)
		ok = ok && v != ""
		return v
	})
	return out, ok
}

// glob returns a root for each folder that matches a pattern.
func glob(kind rootKind, pattern string) []packageRoot {
	found, err := filepath.Glob(pattern)
	if err != nil {
		log.Debugf("endpoint: list %s: %v", pattern, err)
		return nil
	}
	var out []packageRoot
	for _, f := range found {
		out = append(out, folder(kind, f)...)
	}
	return out
}

// folder returns a root for a path that is a folder, or nothing.
func folder(kind rootKind, path string) []packageRoot {
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		return nil
	}
	return []packageRoot{{kind, path}}
}

// dedupe drops each root of a kind that names a folder of an earlier root,
// by its real path.
func dedupe(roots []packageRoot) []packageRoot {
	seen := map[packageRoot]bool{}
	var out []packageRoot
	for _, r := range roots {
		real := filepath.Clean(r.path)
		if p, err := filepath.EvalSymlinks(real); err == nil {
			real = p
		}
		key := packageRoot{r.kind, real}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, r)
	}
	return out
}
