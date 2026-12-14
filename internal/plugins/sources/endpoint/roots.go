package endpoint

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/safedep/dry/log"

	"github.com/safedep/vet/v2/model"
)

// rootKind is a kind of folder that holds installed packages. It names the
// manifest of each folder of the kind, as endpoint/pip-user.
type rootKind string

const (
	npmGlobal rootKind = "endpoint/npm-global"
	pipUser   rootKind = "endpoint/pip-user"
	pipx      rootKind = "endpoint/pipx"
	uvTool    rootKind = "endpoint/uv-tool"
	pipSystem rootKind = "endpoint/pip-system"
	goBin     rootKind = "endpoint/go-bin"
	cargoBin  rootKind = "endpoint/cargo-bin"
	gemUser   rootKind = "endpoint/gem-user"
	gemSystem rootKind = "endpoint/gem-system"
)

// kindReader is how vet reads a folder of one kind with the installed
// extractors.
type kindReader struct {
	// files are the globs, relative to the folder, of the files that the
	// installed extractors read.
	files []string
	// ecosystem is the ecosystem of the packages of the folder.
	ecosystem model.Ecosystem
	// perFile gives one manifest for each file, so that a finding names
	// the binary. A folder of distributions or gems gives one manifest.
	perFile bool
	// maxSize caps each file of the folder, or 0. A binary has the caps of
	// its extractor.
	maxSize int64
}

// maxPythonFile caps a metadata file or an egg of a site-packages folder.
const maxPythonFile = 16 << 20

// pythonFiles are the metadata files of the distributions in a
// site-packages folder.
var pythonFiles = []string{"*.dist-info/METADATA", "*.egg-info/PKG-INFO", "*.egg-info", "*.egg", "*.egg/EGG-INFO/PKG-INFO"}

// kindReaders holds the reader of each kind. The global npm folders have
// their own reader, globalPackages.
var kindReaders = map[rootKind]kindReader{
	pipUser:   {files: pythonFiles, ecosystem: model.EcosystemPyPI, maxSize: maxPythonFile},
	pipx:      {files: pythonFiles, ecosystem: model.EcosystemPyPI, maxSize: maxPythonFile},
	uvTool:    {files: pythonFiles, ecosystem: model.EcosystemPyPI, maxSize: maxPythonFile},
	pipSystem: {files: pythonFiles, ecosystem: model.EcosystemPyPI, maxSize: maxPythonFile},
	goBin:     {files: []string{"*"}, perFile: true},
	cargoBin:  {files: []string{"*"}, perFile: true},
	gemUser:   {files: []string{"cache/*.gem"}, ecosystem: model.EcosystemRubyGems},
	gemSystem: {files: []string{"cache/*.gem"}, ecosystem: model.EcosystemRubyGems},
}

// packageRoot is one folder of installed packages on the machine.
type packageRoot struct {
	kind rootKind
	path string
	// fence is the folder that vet keeps each read of the folder in: the
	// home directory of another user that holds the folder, or with
	// --all-users a machine-wide npm folder that a user can change. The
	// zero fence reads with no fence. vet reads a fenced folder through
	// os.Root, so no link takes a read out of the fence.
	fence fence
	// machine marks a global npm folder in a machine-wide npm folder of the
	// catalogue. It keeps the rule of the machine-wide folder, also when
	// its real path is in the home of another user.
	machine bool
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

// rootPattern is a glob of folders of installed packages, with "/". vet
// globs it under a fixed folder, so a glob character in the name of a home
// directory or of a variable value is a plain character.
type rootPattern struct {
	kind rootKind
	os   osSet
	// base is the fixed folder: "" for the home directory, an absolute
	// path, or a variable of the process as ${NAME}.
	base string
	glob string
}

// homePatterns are the folders of installed packages under a home
// directory. The npm folders apply to each OS, as they did before the other
// kinds came.
var homePatterns = []rootPattern{
	{npmGlobal, anyOS, "", ".npm-global/lib/node_modules"},
	{npmGlobal, anyOS, "", "AppData/Roaming/npm/node_modules"},
	{npmGlobal, anyOS, "", ".nvm/versions/node/*/lib/node_modules"},
	{npmGlobal, anyOS, "", ".volta/tools/image/node/*/lib/node_modules"},
	{npmGlobal, anyOS, "", ".local/share/fnm/node-versions/*/installation/lib/node_modules"},
	{npmGlobal, anyOS, "", "Library/Application Support/fnm/node-versions/*/installation/lib/node_modules"},
	{npmGlobal, anyOS, "", ".asdf/installs/nodejs/*/lib/node_modules"},
	{npmGlobal, anyOS, "", ".local/share/mise/installs/node/*/lib/node_modules"},
	{pipUser, linuxOS, "", ".local/lib/python*/site-packages"},
	{pipUser, macOS, "", "Library/Python/*/lib/python/site-packages"},
	{pipUser, windowsOS, "", "AppData/Roaming/Python/Python*/site-packages"},
	{pipUser, windowsOS, "", "AppData/Local/Programs/Python/Python3*/Lib/site-packages"},
	{pipx, unixOS, "", ".local/share/pipx/venvs/*/lib/python*/site-packages"},
	{pipx, unixOS, "", ".local/pipx/venvs/*/lib/python*/site-packages"},
	{pipx, macOS, "", "Library/Application Support/pipx/venvs/*/lib/python*/site-packages"},
	{pipx, windowsOS, "", "pipx/venvs/*/Lib/site-packages"},
	{pipx, windowsOS, "", ".local/pipx/venvs/*/Lib/site-packages"},
	{pipx, windowsOS, "", "AppData/Local/pipx/pipx/venvs/*/Lib/site-packages"},
	{uvTool, unixOS, "", ".local/share/uv/tools/*/lib/python*/site-packages"},
	{uvTool, windowsOS, "", "AppData/Roaming/uv/tools/*/Lib/site-packages"},
	{goBin, anyOS, "", "go/bin"},
	{cargoBin, anyOS, "", ".cargo/bin"},
	{gemUser, unixOS, "", ".gem/ruby/*"},
	{gemUser, unixOS, "", ".local/share/gem/ruby/*"},
}

// systemPatterns are the machine-wide folders of installed packages. vet
// reads them with --all-users only. The Python and Ruby folders of the OS
// package manager stay out: they hold the packages of the distribution, not
// what a user installed.
var systemPatterns = []rootPattern{
	{npmGlobal, unixOS, "/usr/local/lib", "node_modules"},
	{npmGlobal, unixOS, "/usr/lib", "node_modules"},
	{npmGlobal, unixOS, "/opt/homebrew/lib", "node_modules"},
	{npmGlobal, windowsOS, "${ProgramFiles}", "nodejs/node_modules"},
	{pipSystem, unixOS, "/usr/local/lib", "python3*/site-packages"},
	{pipSystem, linuxOS, "/usr/local/lib", "python3*/dist-packages"},
	{pipSystem, macOS, "/Library/Python", "*/site-packages"},
	{pipSystem, macOS, "/opt/homebrew/lib", "python3*/site-packages"},
	{pipSystem, windowsOS, "${ProgramFiles}", "Python3*/Lib/site-packages"},
	{gemSystem, linuxOS, "/var/lib/gems", "*"},
	{gemSystem, macOS, "/opt/homebrew/lib/ruby/gems", "*"},
}

// userHome is a home directory whose folders vet reads.
type userHome struct {
	path string
	// current is the home of the user that runs vet. vet puts the
	// variables of the process only in a value of its .npmrc.
	current bool
}

// homeRoots returns the folders of installed packages of one home
// directory: the patterns of the OS and the npm prefix of its .npmrc. A
// folder of another user must be under the home directory or be a
// machine-wide folder, so that the .npmrc or a link of a user cannot make
// root read a folder that the user cannot read.
func homeRoots(goos string, h userHome, getenv func(string) string) []packageRoot {
	var out []packageRoot
	for _, p := range homePatterns {
		if p.os.has(goos) {
			out = append(out, globUnder(p.kind, h.path, p.glob)...)
		}
	}
	if prefix := npmrcPrefix(goos, h, getenv); prefix != "" {
		out = append(out, folder(npmGlobal, npmPrefixRoot(goos, prefix))...)
	}
	if h.current {
		return out
	}
	allowed := []string{h.path}
	for _, p := range systemPatterns {
		if p.kind == npmGlobal && p.os.has(goos) {
			if base, ok := expand(p.base, getenv); ok {
				allowed = append(allowed, filepath.Join(base, filepath.FromSlash(p.glob)))
			}
		}
	}
	kept := out[:0]
	for _, r := range out {
		real, err := filepath.EvalSymlinks(r.path)
		switch {
		case err != nil:
			log.Warnf("endpoint: %s: %v", r.path, err)
		case withinReal(real, allowed[:1]):
			r.fence = homeFence(h.path)
			kept = append(kept, r)
		case withinReal(real, allowed[1:]):
			// vet keeps the real path. A link of the user that changes
			// after the check then cannot move the read.
			r.path = real
			kept = append(kept, r)
		default:
			log.Warnf("endpoint: %s is outside the home directory %s, so vet does not read it", r.path, h.path)
		}
	}
	return kept
}

// fenceHomes fences each folder with no fence whose real path is in the
// home of another user to that home. The environment of root or a command
// on the PATH of root can name such a folder, as homeRoots finds the
// folders of the home itself. vet names the folder by its real path under
// the home, so the engine also reads it through the fence of the home.
func fenceHomes(roots []packageRoot, homes []userHome) {
	for i, r := range roots {
		if !r.fence.none() || r.machine {
			continue
		}
		real := realPath(r.path)
		for _, h := range homes {
			if h.current {
				continue
			}
			if rel, ok := relUnder(realPath(h.path), real); ok {
				roots[i].path, roots[i].fence = filepath.Join(h.path, rel), homeFence(h.path)
				break
			}
		}
	}
}

// fenceMachineFolders fences each global npm folder in a machine-wide npm
// folder that a user can change to that machine-wide folder, and reads it
// by its real path. Root does not always own such a folder: on Intel macOS,
// Homebrew gives /usr/local/lib to a user. The fence keeps a link of that
// user from making root read a file out of the folder. machine holds the
// machine-wide folders. trusted reports a folder that only root can change.
// Such a folder needs no fence, so a link of root out of it works, as the
// link of Debian from /usr/lib/node_modules/npm to /usr/share/nodejs/npm.
// A link of a user can move a machine-wide folder into the home of another
// user. The folder still gets the rule of a machine-wide folder, so vet does
// not read the packages of that home as machine-wide packages.
func fenceMachineFolders(roots, machine []packageRoot, trusted func(string) bool) {
	type folder struct {
		real  string
		fence fence
	}
	var folders []folder
	for _, m := range machine {
		if m.kind != npmGlobal {
			continue
		}
		f := folder{real: realPath(m.path)}
		if trusted == nil || !trusted(m.path) {
			f.fence = machineFence(m.path, trusted)
		}
		folders = append(folders, f)
	}
	for i, r := range roots {
		if r.kind != npmGlobal || !r.fence.none() {
			continue
		}
		real := realPath(r.path)
		for _, f := range folders {
			if _, ok := relUnder(f.real, real); ok {
				roots[i].path, roots[i].fence, roots[i].machine = real, f.fence, true
				break
			}
		}
	}
}

// machineFence returns the fence of a machine-wide folder that a user can
// change. vet opens the deepest folder of its path that trusted accepts,
// and then each other folder of the path with no link, so a link at the
// folder or above it cannot move the fence. Windows has no owner uid that
// vet checks, so on Windows vet fences the real path of the folder.
func machineFence(dir string, trusted func(string) bool) fence {
	real := realPath(dir)
	if runtime.GOOS == "windows" {
		return fence{dir: real, fs: fencedFS(real)}
	}
	anchor, rel := trustedAnchor(dir, trusted)
	return fence{dir: real, fs: anchoredFS(real, anchor, rel)}
}

// trustedAnchor returns the deepest folder of the path dir that trusted
// accepts, or else the root of the volume, and the path of dir from it.
func trustedAnchor(dir string, trusted func(string) bool) (anchor, rel string) {
	dir = filepath.Clean(dir)
	for p := dir; trusted != nil; p = filepath.Dir(p) {
		if rel, ok := relUnder(p, dir); ok && trusted(p) {
			return p, rel
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	anchor = fsRoot(dir)
	rel, _ = relUnder(anchor, dir)
	return anchor, rel
}

// withinReal reports a real path that is under the real path of one of the
// folders.
func withinReal(real string, folders []string) bool {
	for _, f := range folders {
		base, err := filepath.EvalSymlinks(f)
		if err != nil {
			continue
		}
		if _, ok := relUnder(base, real); ok {
			return true
		}
	}
	return false
}

// systemRoots returns the machine-wide folders of installed packages.
func systemRoots(goos string, getenv func(string) string) []packageRoot {
	var out []packageRoot
	for _, p := range systemPatterns {
		if !p.os.has(goos) {
			continue
		}
		if base, ok := expand(p.base, getenv); ok {
			out = append(out, globUnder(p.kind, filepath.FromSlash(base), p.glob)...)
		}
	}
	return out
}

// envRoots returns the folders of installed packages that the variables of
// the process name. They belong to the user that runs vet.
func envRoots(goos string, getenv func(string) string) []packageRoot {
	var out []packageRoot
	add := func(kind rootKind, base, glob string) {
		if filepath.IsAbs(base) {
			out = append(out, globUnder(kind, base, glob)...)
		}
	}
	site := "*/lib/python*/site-packages"
	if goos == "windows" {
		site = "*/Lib/site-packages"
	}
	add(goBin, getenv("GOBIN"), ".")
	for _, p := range filepath.SplitList(getenv("GOPATH")) {
		add(goBin, p, "bin")
	}
	add(cargoBin, getenv("CARGO_HOME"), "bin")
	add(gemUser, getenv("GEM_HOME"), ".")
	add(pipx, getenv("PIPX_HOME"), "venvs/"+site)
	add(uvTool, getenv("UV_TOOL_DIR"), site)
	// npm reads its config variables with no regard to case.
	for _, name := range []string{"NPM_CONFIG_PREFIX", "npm_config_prefix"} {
		if v := getenv(name); filepath.IsAbs(v) {
			out = append(out, folder(npmGlobal, npmPrefixRoot(goos, v))...)
		}
	}
	return out
}

// goModCache returns the Go module cache that the variables of the process
// name: GOMODCACHE, else pkg/mod in the first GOPATH folder. It returns ""
// when neither is set. The go/pkg/mod entry of packageCaches matches the
// default cache, ~/go/pkg/mod.
func goModCache(getenv func(string) string) string {
	if v := getenv("GOMODCACHE"); filepath.IsAbs(v) {
		return filepath.Clean(v)
	}
	if list := filepath.SplitList(getenv("GOPATH")); len(list) > 0 && filepath.IsAbs(list[0]) {
		return filepath.Join(list[0], "pkg", "mod")
	}
	return ""
}

// pathRoots returns the global npm folders of the node and npm commands on
// PATH. vet follows the links of each command to find its install, and
// runs no command. /opt/node22/bin/node gives /opt/node22/lib/node_modules.
func pathRoots(goos, list string) []packageRoot {
	names := []string{"node", "npm"}
	if goos == "windows" {
		names = []string{"node.exe", "npm.cmd"}
	}
	var out []packageRoot
	for _, dir := range filepath.SplitList(list) {
		// A relative entry names a folder of the current directory, which
		// is not an install. npm puts node_modules/.bin of a project on
		// PATH for a script, and that is not a global install either.
		if !filepath.IsAbs(dir) || slices.Contains(strings.Split(filepath.ToSlash(dir), "/"), "node_modules") {
			continue
		}
		for _, name := range names {
			bin := filepath.Join(dir, name)
			if info, err := os.Stat(bin); err != nil || !info.Mode().IsRegular() {
				continue
			}
			paths := []string{bin}
			if real, err := filepath.EvalSymlinks(bin); err == nil && real != bin {
				paths = append(paths, real)
			}
			for _, p := range paths {
				if root, ok := npmBinRoot(goos, p); ok {
					out = append(out, folder(npmGlobal, root)...)
				}
			}
		}
	}
	return out
}

// npmBinRoot returns the global npm folder of a node or npm command, when
// the command has the layout of a global install: PREFIX/bin/node with
// PREFIX/lib/node_modules, the npm command of PREFIX/lib/node_modules/npm,
// or on Windows PREFIX\node.exe with PREFIX\node_modules.
func npmBinRoot(goos, bin string) (string, bool) {
	slash := filepath.ToSlash(bin)
	if i := strings.LastIndex(slash, "/node_modules/"); i >= 0 {
		root := slash[:i+len("/node_modules")]
		if !strings.HasPrefix(slash[i:], "/node_modules/npm/") {
			return "", false
		}
		if goos != "windows" && path.Base(path.Dir(root)) != "lib" {
			return "", false
		}
		return filepath.FromSlash(root), true
	}
	if goos == "windows" {
		return npmPrefixRoot(goos, filepath.Dir(bin)), true
	}
	if filepath.Base(filepath.Dir(bin)) != "bin" {
		return "", false
	}
	return npmPrefixRoot(goos, filepath.Dir(filepath.Dir(bin))), true
}

// npmPrefixRoot returns the global npm folder of an npm prefix:
// PREFIX/lib/node_modules, or PREFIX\node_modules on Windows.
func npmPrefixRoot(goos, prefix string) string {
	if goos == "windows" {
		return filepath.Join(prefix, "node_modules")
	}
	return filepath.Join(prefix, "lib", "node_modules")
}

// maxConfigFile is the largest .npmrc or package.json that the source
// reads. A real one is a few KiB.
const maxConfigFile = 1 << 20

// npmrcVar is a variable in an .npmrc value, as ${HOME}.
var npmrcVar = regexp.MustCompile(`\$\{([^}]+)\}`)

// npmrcPrefix returns the absolute prefix key of the .npmrc of a home
// directory, or "". npm puts ${NAME} variables in a value, and vet puts a
// leading ~ to the home directory. HOME, USERPROFILE and, on Windows,
// APPDATA name the folders of the home directory. vet puts another
// variable only in the .npmrc of the current user, and a value with an
// empty variable gives no prefix.
func npmrcPrefix(goos string, h userHome, getenv func(string) string) string {
	file := filepath.Join(h.path, ".npmrc")
	g := folderFS(h.path)
	if !h.current {
		g = fencedFS(h.path)
	}
	data, err := readFile(g, ".npmrc", maxConfigFile)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Warnf("endpoint: %s: %v", file, err)
		}
		return ""
	}
	var prefix string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, maxConfigFile+1)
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
		log.Warnf("endpoint: read %s: %v", file, err)
		return ""
	}
	vars := func(name string) string {
		switch {
		case name == "HOME" || name == "USERPROFILE":
			return h.path
		case goos == "windows" && strings.EqualFold(name, "APPDATA"):
			return filepath.Join(h.path, "AppData", "Roaming")
		case h.current:
			return getenv(name)
		}
		return ""
	}
	empty := false
	prefix = npmrcVar.ReplaceAllStringFunc(prefix, func(v string) string {
		value := vars(v[2 : len(v)-1])
		empty = empty || value == ""
		return value
	})
	if empty {
		return ""
	}
	if rest, ok := strings.CutPrefix(prefix, "~"); ok && (rest == "" || rest[0] == '/' || rest[0] == '\\') {
		prefix = h.path + rest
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

// globUnder returns a root for each folder under base that matches a glob
// with "/". base is a plain path, so a glob character in it matches only
// itself.
func globUnder(kind rootKind, base, glob string) []packageRoot {
	found, err := fs.Glob(os.DirFS(base), glob)
	if err != nil {
		log.Debugf("endpoint: list %s under %s: %v", glob, base, err)
		return nil
	}
	var out []packageRoot
	for _, f := range found {
		out = append(out, folder(kind, filepath.Join(base, filepath.FromSlash(f)))...)
	}
	return out
}

// folder returns a root for a path that is a folder, or nothing.
func folder(kind rootKind, p string) []packageRoot {
	if info, err := os.Stat(p); err != nil || !info.IsDir() {
		return nil
	}
	return []packageRoot{{kind: kind, path: p}}
}

// dedupe drops each root that names the folder of an earlier root, by its
// real path. The first kind wins, so GEM_HOME of a machine-wide gem folder
// gives one manifest.
func dedupe(roots []packageRoot) []packageRoot {
	seen := map[string]bool{}
	var out []packageRoot
	for _, r := range roots {
		real := realPath(r.path)
		if seen[real] {
			continue
		}
		seen[real] = true
		out = append(out, r)
	}
	return out
}

// realPath returns the real path of a path, or the clean path when vet
// cannot resolve it.
func realPath(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return filepath.Clean(p)
}
