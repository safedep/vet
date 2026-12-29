// Package endpoint is the source of vet endpoint audit. It reads this
// machine: the AI tools, MCP servers, agent skills and editor plugins as
// inventory, the IDE extensions and the installed packages of the machine
// (global npm, user Python, Go and Rust binaries, gems) as packages, and
// the agent and editor config files for the controls. vet scan never uses
// it, so a project scan never reads $HOME.
package endpoint

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/safedep/dry/log"

	"github.com/safedep/vet/v2/internal/endpoint/inventory"
	"github.com/safedep/vet/v2/internal/endpoint/inventory/scanners"
	"github.com/safedep/vet/v2/internal/plugins/extractors"
	"github.com/safedep/vet/v2/internal/plugins/extractors/installed"
	"github.com/safedep/vet/v2/internal/plugins/extractors/scalibr"
	"github.com/safedep/vet/v2/internal/plugins/internal/agentfiles"
	"github.com/safedep/vet/v2/internal/plugins/internal/hiddencode"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// Name is the registered name of the source.
const Name = "endpoint"

// Options configure the source.
type Options struct {
	// AllUsers reads the home directory of every user. It needs root.
	AllUsers bool `json:"all_users"`
	// Projects are folders of repositories. vet reads the files of each one
	// that can run code or hide it: agent and editor configs, build configs,
	// assets and scripts.
	Projects []string `json:"projects,omitempty"`
	// Packages selects the package files that vet also reads in the
	// Projects folders. Empty reads only the files of the controls.
	Packages model.Packages `json:"packages,omitempty"`
	// NoMachinePackages turns off the packages of the machine package
	// folders. vet still checks the npm entry scripts of each global npm
	// folder.
	NoMachinePackages bool `json:"no_machine_packages,omitempty"`
	// SecretWords mark a flag, a header or a URL query key of an MCP server
	// as a secret, in addition to the built-in words.
	SecretWords []string `json:"secret_words,omitempty"`
}

// CodeOtherVolume is the diagnostic code of a global npm folder on another
// volume than the home directory. vet does not check its npm entry scripts.
const CodeOtherVolume = "endpoint_other_volume"

// otherVolume says that vet does not check the npm entry scripts of a
// global npm folder on another volume than root.
func otherVolume(dir, root string) *report.Diagnostic {
	return &report.Diagnostic{
		Level: report.DiagnosticWarning, Code: CodeOtherVolume, Component: Name,
		Message: fmt.Sprintf("the global npm folder %s is on another volume than %s, so vet does not check its npm entry scripts", dir, root),
	}
}

// CodePackageCap is the diagnostic code of a --projects folder that holds
// more package files than vet reads.
const CodePackageCap = "endpoint_package_cap"

// System is what the source reads from the machine. Tests replace it.
type System struct {
	Hostname func() (string, error)
	// Home is the home directory of the current user.
	Home func() (string, error)
	// Homes lists the home directories of every user.
	Homes func() ([]string, error)
	// Privileged reports that the process can read every home directory.
	Privileged func() bool
	// OS is the GOOS value of the machine. It selects the folders of
	// installed packages.
	OS string
	// Getenv reads a variable of the process. Nil reads none.
	Getenv func(string) string
	// machineRoots lists the machine-wide folders of installed packages.
	// Nil lists none. The tests of the package set it.
	machineRoots func() []packageRoot
	// trusted reports a folder that only root can change. Nil trusts no
	// folder. The tests of the package set it.
	trusted func(dir string) bool
	// Scanners builds the inventory scanners.
	Scanners func() ([]inventory.Scanner, error)
	// User returns the account that owns a home directory.
	User func(home string) *report.InventoryUser
}

// DefaultSystem reads the real machine.
func DefaultSystem() System {
	return System{
		Hostname:     os.Hostname,
		Home:         os.UserHomeDir,
		Homes:        userHomes,
		Privileged:   privileged,
		OS:           runtime.GOOS,
		Getenv:       os.Getenv,
		Scanners:     func() ([]inventory.Scanner, error) { return scanners.Build(nil) },
		User:         homeUser,
		machineRoots: func() []packageRoot { return systemRoots(runtime.GOOS, os.Getenv) },
		trusted:      rootOnly,
	}
}

// ErrNeedsRoot is the error of --all-users without root.
var ErrNeedsRoot = errors.New("endpoint: reading every user needs root")

// Source yields one artifact: the machine.
type Source struct {
	opts Options
	sys  System
}

// New returns the source.
func New(o Options, sys System) *Source { return &Source{opts: o, sys: sys} }

// Key returns the target key of the machine, endpoint:<hostname>.
func Key(hostname string) string { return "endpoint:" + strings.ToLower(hostname) }

// Artifacts yields the machine.
func (s *Source) Artifacts(ctx context.Context) iter.Seq2[plugin.Artifact, error] {
	return func(yield func(plugin.Artifact, error) bool) {
		a, err := s.artifact(ctx)
		yield(a, err)
	}
}

func (s *Source) getenv(name string) string {
	if s.sys.Getenv == nil {
		return ""
	}
	return s.sys.Getenv(name)
}

func (s *Source) artifact(ctx context.Context) (plugin.Artifact, error) {
	host, err := s.sys.Hostname()
	if err != nil {
		return plugin.Artifact{}, fmt.Errorf("endpoint: hostname: %w", err)
	}
	homes, err := s.homes()
	if err != nil {
		return plugin.Artifact{}, err
	}
	root := fsRoot(homes[0])
	a := plugin.Artifact{
		Kind: plugin.ArtifactEndpoint, Label: "endpoint " + host, Key: Key(host),
		Path: root,
	}
	files := fileUses{}
	for _, h := range s.userHomes(homes) {
		home := h.path
		items, err := s.inventory(ctx, h)
		if err != nil {
			return plugin.Artifact{}, err
		}
		var user *report.InventoryUser
		if s.sys.User != nil {
			user = s.sys.User(home)
		}
		a.Homes = append(a.Homes, plugin.Home{Path: home, User: user})
		for _, it := range items {
			a.Inventory = append(a.Inventory, toRecord(it, user))
			if p := configFile(it); p != "" {
				files.add(p, forControls)
			}
			if m := extensionManifest(it); m != nil {
				a.Manifests = mergeManifest(a.Manifests, m)
			}
		}
		for _, f := range agentfiles.HomeFiles {
			files.add(filepath.Join(home, filepath.FromSlash(f)), forControls)
		}
	}
	roots := s.roots(homes)
	vol := s.volume(root, homes, roots)
	if !s.opts.NoMachinePackages {
		ms, err := machinePackages(ctx, roots)
		if err != nil {
			return plugin.Artifact{}, err
		}
		a.Manifests = append(a.Manifests, ms...)
	}
	entries, outside := npmEntryFiles(roots, root, filepath.VolumeName)
	for _, f := range entries {
		files.add(f, forControls)
	}
	for _, r := range outside {
		a.Diagnostics = append(a.Diagnostics, otherVolume(r, root))
	}
	projects, err := CheckProjects(homes[0], s.opts.Projects)
	if err != nil {
		return plugin.Artifact{}, err
	}
	readers, err := packageReaders(s.opts.Packages)
	if err != nil {
		return plugin.Artifact{}, err
	}
	// The walk reads no package file in a machine package folder that the
	// audit reads already. With the machine packages off, the walk reads it.
	machine := map[string]bool{}
	var globalNPM []string
	if !s.opts.NoMachinePackages {
		for _, r := range roots {
			machine[filepath.Clean(r.path)] = true
			machine[realPath(r.path)] = true
			if r.kind == npmGlobal {
				globalNPM = append(globalNPM, realPath(r.path))
			}
		}
	}
	var caches []string
	if c := goModCache(s.getenv); c != "" {
		caches = []string{c, realPath(c)}
	}
	for _, dir := range projects {
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return plugin.Artifact{}, fmt.Errorf("endpoint: --projects %s: %w", dir, err)
		}
		w := projectWalk{
			ctx: ctx, project: dir, real: real, files: files, root: root, readers: readers,
			installed: s.opts.Packages.Installed(), machine: machine, globalNPM: globalNPM, caches: caches, vol: &vol,
		}
		if err := w.walk(dir, real, scope{controls: true, packages: len(readers) > 0}); err != nil {
			return plugin.Artifact{}, err
		}
		if w.pkgsFull {
			a.Diagnostics = append(a.Diagnostics, &report.Diagnostic{
				Level: report.DiagnosticWarning, Code: CodePackageCap, Component: Name,
				Message: fmt.Sprintf("--projects %s holds more than %d package files, so the report misses the packages of the others", dir, maxPackageFiles),
			})
		}
	}
	a.Root = vol
	a.Include, a.ControlOnly = include(root, files)
	sortManifests(a.Manifests)
	return a, nil
}

func (s *Source) homes() ([]string, error) {
	if !s.opts.AllUsers {
		h, err := s.sys.Home()
		if err != nil {
			return nil, fmt.Errorf("endpoint: home directory: %w", err)
		}
		return []string{h}, nil
	}
	if !s.sys.Privileged() {
		return nil, ErrNeedsRoot
	}
	homes, err := s.sys.Homes()
	if err != nil {
		return nil, err
	}
	if len(homes) == 0 {
		return nil, errors.New("endpoint: no home directory found")
	}
	sort.Strings(homes)
	return homes, nil
}

// maxInventoryFile caps each file that the inventory scanners read in the
// home of another user, so a large or sparse file of a user cannot fill
// the memory of root. A real ~/.claude.json can hold several MiB of project
// history. It is a variable for the tests.
var maxInventoryFile int64 = 32 << 20

// inventory runs the inventory scanners on the home h. The scanners read
// the home of another user through the fence of the home, with a size cap
// on each file. A file over the cap is a file that vet cannot read.
func (s *Source) inventory(ctx context.Context, h userHome) ([]*inventory.Item, error) {
	scs, err := s.sys.Scanners()
	if err != nil {
		return nil, err
	}
	cfg := inventory.ScanConfig{HomeDir: h.path, Scopes: []inventory.Scope{inventory.ScopeSystem}, SecretWords: s.opts.SecretWords}
	if !h.current {
		cfg.Files = inventory.FilesIn(h.path, fencedFS(h.path).withLimit(maxInventoryFile))
		cfg.OtherUser = true
	}
	var out []*inventory.Item
	for _, sc := range scs {
		err := sc.Scan(ctx, cfg, func(it *inventory.Item) error {
			out = append(out, it)
			return nil
		})
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			// One broken scanner does not hide the others.
			log.Warnf("endpoint: %s: %v", sc.Name(), err)
		}
	}
	return out, nil
}

// configFile returns the config file of an item that the controls read:
// the file of an MCP server or of an agent. Extensions and skills have no
// such file.
func configFile(it *inventory.Item) string {
	switch it.Kind {
	case inventory.KindMCPServer, inventory.KindCodingAgent, inventory.KindProjectConfig, inventory.KindAgentPlugin:
		return it.ConfigPath
	}
	return ""
}

// fileUse is what reads a file of the artifact: the controls, the package
// extractors, or both.
type fileUse uint8

const (
	forControls fileUse = 1 << iota
	forPackages
)

// fileUses holds the files of the artifact and what reads each one.
type fileUses map[string]fileUse

func (f fileUses) add(p string, u fileUse) { f[p] |= u }

// include returns the paths relative to root of the files that exist, and
// those of them that only the controls read.
func include(root string, files fileUses) (out, controlOnly []string) {
	for f, use := range files {
		info, err := os.Stat(f)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		rel, err := filepath.Rel(root, f)
		if err != nil || strings.HasPrefix(rel, "..") {
			// A file on another volume than the home directory, on Windows.
			log.Warnf("endpoint: %s is outside %s, so vet does not check it", f, root)
			continue
		}
		out = append(out, filepath.ToSlash(rel))
		if use&forPackages == 0 {
			controlOnly = append(controlOnly, filepath.ToSlash(rel))
		}
	}
	sort.Strings(out)
	sort.Strings(controlOnly)
	return out, controlOnly
}

// roots returns the folders of installed packages of the machine: those of
// each home directory, those that the variables of the process and the
// commands on PATH name, and with --all-users those of the machine. With
// --all-users, a folder in the home of another user gets the fence of the
// home, and a global npm folder in a machine-wide npm folder gets the fence
// of the machine-wide folder.
func (s *Source) roots(homes []string) []packageRoot {
	var out []packageRoot
	for _, h := range s.userHomes(homes) {
		out = append(out, homeRoots(s.sys.OS, h, s.getenv)...)
	}
	out = append(out, envRoots(s.sys.OS, s.getenv)...)
	out = append(out, pathRoots(s.sys.OS, s.getenv("PATH"))...)
	var machine []packageRoot
	if s.opts.AllUsers && s.sys.machineRoots != nil {
		machine = s.sys.machineRoots()
	}
	out = dedupe(append(out, machine...))
	fenceMachineFolders(out, machine, s.sys.trusted)
	fenceHomes(out, s.userHomes(homes))
	return out
}

// userHomes marks the home of the user that runs vet among the homes.
func (s *Source) userHomes(homes []string) []userHome {
	current := ""
	if h, err := s.sys.Home(); err == nil {
		current = realPath(h)
	}
	out := make([]userHome, 0, len(homes))
	for _, h := range homes {
		out = append(out, userHome{path: h, current: realPath(h) == current})
	}
	return out
}

// volume returns the file system of the artifact, from the volume root. A
// file under the home of another user, or under a fenced folder of
// installed packages, goes through the fence of that folder.
func (s *Source) volume(root string, homes []string, roots []packageRoot) endpointFS {
	v := endpointFS{plain: folderFS(root)}
	for _, h := range s.userHomes(homes) {
		if !h.current {
			v.addFence(root, homeFence(h.path))
		}
	}
	for _, r := range roots {
		v.addFence(root, r.fence)
	}
	return v
}

// npmEntryFiles returns the npm entry scripts of each global npm folder,
// and the folders on another volume than root. vet reads one file system,
// so it reports such a folder once and does not check its scripts.
// PolinRider overwrites npm/lib/cli.js, so each npm or npx command starts
// the malware again.
func npmEntryFiles(roots []packageRoot, root string, volume func(string) string) (files, outside []string) {
	for _, r := range roots {
		if r.kind != npmGlobal {
			continue
		}
		if !strings.EqualFold(volume(r.path), volume(root)) {
			outside = append(outside, r.path)
			continue
		}
		for _, f := range hiddencode.EntryFiles(filepath.ToSlash(r.path)) {
			f = filepath.FromSlash(f)
			// An entry script of a fenced folder must stay in the fence, as
			// each read of the folder does.
			if r.fence.none() || r.fence.holds(f) {
				files = append(files, f)
			}
		}
	}
	return files, outside
}

// machinePackages reads the folders of installed packages of the machine,
// whatever the package selection of the --projects folders.
func machinePackages(ctx context.Context, roots []packageRoot) ([]*model.Manifest, error) {
	exs, err := installed.Extractors()
	if err != nil {
		return nil, err
	}
	var npm []packageRoot
	var out []*model.Manifest
	for _, r := range roots {
		if r.kind == npmGlobal {
			npm = append(npm, r)
			continue
		}
		out = append(out, rootPackages(ctx, exs, r)...)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	ms, err := globalPackages(ctx, npm)
	if err != nil {
		return nil, err
	}
	return append(out, ms...), nil
}

// projectSkipDirs are the folders that hold no file of the project itself,
// or that are too large to walk on each audit.
var projectSkipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, ".venv": true, "venv": true,
	"__pycache__": true, ".gradle": true, "target": true, ".next": true, ".cache": true, ".npm": true,
}

// installFolders are the folders that hold installed packages. The walk
// enters them for the installed packages only.
var installFolders = map[string]bool{"node_modules": true, ".venv": true, "venv": true, "site-packages": true, "dist-packages": true}

// packageCaches are the package caches that a home directory holds. The
// walk reads no package file under them: a cache holds every version that
// a tool downloaded, not what a project installs. The list is that of
// FOU-421 for vet scan of a home directory.
var packageCaches = []string{"go/pkg/mod", ".cache", ".cargo/registry", ".m2/repository", ".gradle/caches", ".npm", ".pnpm-store", "Library/Caches"}

// maxProjectFiles caps the files of the controls that --projects adds for
// one folder. It is a variable for the tests.
var maxProjectFiles = 100000

// maxPackageFiles caps the package files that --packages adds for one
// --projects folder. It is a variable for the tests. A package file never
// takes the place of a file of the controls, so the attack checks reach
// as far with each --packages value.
var maxPackageFiles = 100000

// packageReaders returns the package extractors of a selection: the
// extractors of extractors.For that read packages, not the file itself.
// The controls read their files with no selection, so it returns none for
// an empty selection.
func packageReaders(p model.Packages) ([]filesystem.Extractor, error) {
	if p == "" {
		return nil, nil
	}
	exs, err := extractors.For(p)
	if err != nil {
		return nil, err
	}
	var out []filesystem.Extractor
	for _, e := range exs {
		if !scalibr.ReadsFileOnly(e) {
			out = append(out, e)
		}
	}
	return out, nil
}

// scope is what the walk reads in a folder.
type scope struct {
	// controls reads the files of the controls.
	controls bool
	// packages reads the files of the package extractors.
	packages bool
	// in is the install folder that holds the folder, as node_modules or
	// site-packages, or "".
	in string
}

// projectWalk adds the files of the repositories under one --projects
// folder that can run code or hide it. A worm that spreads to every
// repository on a machine changes these files. The source files stay out,
// so a large folder of repositories stays fast to audit. With --packages it
// also adds the files that the package extractors read. The file caps hold
// for the whole folder, with the linked folders that the walk follows.
type projectWalk struct {
	ctx     context.Context
	project string
	// real is the real path of the --projects folder.
	real  string
	files fileUses
	links extractors.Links
	// root is the root of the artifact. The extractors get the path of a
	// file from it.
	root string
	// readers are the package extractors of the selection, or none.
	readers []filesystem.Extractor
	// installed enters the install folders.
	installed bool
	// machine holds the machine package folders. The walk reads no package
	// file in them, because the audit reads them already.
	machine map[string]bool
	// globalNPM holds the real paths of the global npm folders that the
	// audit reads.
	globalNPM []string
	// caches holds the package caches that the environment names, by name
	// and by real path. The walk reads no package file in them.
	caches []string
	// vol is the file system of the artifact. The walk binds a folder of
	// another user that it reads under another name to the fence of the
	// home.
	vol      *endpointFS
	added    int
	packages int
	full     bool
	pkgsFull bool
}

// done reports a walk that can add no more files.
func (w *projectWalk) done() bool {
	return w.full && (len(w.readers) == 0 || w.pkgsFull)
}

// frame is a folder of the walk and its scope.
type frame struct {
	dir string
	s   scope
}

// walk reads the folder real under the name dir, with the scope at: the
// controls read the name of a linked folder, such as .vscode. The walk
// keeps the scopes of the folders that hold the current entry only.
func (w *projectWalk) walk(dir, real string, at scope) error {
	var stack []frame
	scopeOf := func(parent string) scope {
		for len(stack) > 0 && stack[len(stack)-1].dir != parent {
			stack = stack[:len(stack)-1]
		}
		if len(stack) == 0 {
			return scope{}
		}
		return stack[len(stack)-1].s
	}
	if w.readsNoPackages(dir, real) {
		at.packages = false
	}
	if err := w.vol.bind(w.root, dir, real); err != nil {
		return err
	}
	return filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
		if w.done() {
			return fs.SkipAll
		}
		onDisk := p
		if rel, relErr := filepath.Rel(real, p); relErr == nil {
			p = filepath.Join(dir, rel)
		}
		if w.ctx.Err() != nil {
			return w.ctx.Err()
		}
		if err != nil {
			// An unreadable folder does not stop the audit.
			log.Warnf("endpoint: %s: %v", p, err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			s := at
			if p != dir {
				s = w.enter(p, onDisk, scopeOf(filepath.Dir(p)))
			}
			if !s.controls && !s.packages {
				return fs.SkipDir
			}
			stack = append(stack, frame{p, s})
			return nil
		}
		s := scopeOf(filepath.Dir(p))
		var info fs.FileInfo
		if d.Type()&fs.ModeSymlink != 0 {
			// An editor follows a link such as .vscode or .vscode/tasks.json.
			var err error
			info, err = os.Stat(p)
			switch {
			case err != nil:
				return nil
			case info.IsDir() && extractors.FollowsLink(d.Name()):
				return w.follow(p, s)
			case info.IsDir():
				return w.addLinkedPackage(p, s)
			case !info.Mode().IsRegular():
				return nil
			}
		} else if !d.Type().IsRegular() {
			return nil
		}
		if s.controls && projectFile(filepath.ToSlash(p)) {
			w.addControl(p)
		}
		if s.packages && !w.pkgsFull {
			w.addPackage(p, d, info)
		}
		if w.done() {
			return fs.SkipAll
		}
		return nil
	})
}

// enter returns the scope of the folder p, at real on disk, from the scope
// of its parent.
func (w *projectWalk) enter(p, real string, parent scope) scope {
	name := filepath.Base(p)
	s := scope{in: parent.in}
	if s.in == "" && installed.IsInstallDir(name) {
		s.in = name
	}
	skip := projectSkipDirs[name] && !repository(p)
	s.controls = parent.controls && !skip
	if !parent.packages || w.pkgsFull || w.readsNoPackages(p, real) {
		return s
	}
	switch {
	case parent.in == "node_modules":
		s.packages = npmFolder(p, name)
	case parent.in != "":
		s.packages = pythonFolder(name, filepath.Base(filepath.Dir(p)))
	case installFolders[name]:
		s.packages = w.installed
	default:
		s.packages = !skip
	}
	return s
}

// npmFolder reports a folder under node_modules that can hold
// node_modules/NAME/package.json: a package, a scope, a nested
// node_modules, or a folder of the pnpm store. The walk skips the other
// folders of a package, so it reads a large node_modules fast.
// known gap: a node_modules folder inside another folder of a package,
// such as pkg/dist/node_modules, stays out.
func npmFolder(p, name string) bool {
	parent := filepath.Base(filepath.Dir(p))
	switch {
	case name == "node_modules":
		return true
	case parent == "node_modules":
		return name == ".pnpm" || !strings.HasPrefix(name, ".")
	case strings.HasPrefix(parent, "@"):
		return filepath.Base(filepath.Dir(filepath.Dir(p))) == "node_modules"
	}
	return parent == ".pnpm"
}

// pythonFolder reports a folder under site-packages or dist-packages that
// holds the metadata of a distribution.
func pythonFolder(name, parent string) bool {
	if installed.IsInstallDir(parent) {
		return strings.HasSuffix(name, ".dist-info") || strings.HasSuffix(name, ".egg-info") || strings.HasSuffix(name, ".egg")
	}
	return name == "EGG-INFO" && strings.HasSuffix(parent, ".egg")
}

// readsNoPackages reports a folder whose package files the walk does not
// read: a machine package folder, or a package cache or a folder in one.
// p is the name of the folder in the walk, and real is its path on disk.
func (w *projectWalk) readsNoPackages(p, real string) bool {
	if w.machine[filepath.Clean(p)] || w.machine[real] || packageCache(p) || packageCache(real) {
		return true
	}
	for _, c := range w.caches {
		if _, ok := relUnder(c, p); ok {
			return true
		}
		if _, ok := relUnder(c, real); ok {
			return true
		}
	}
	return false
}

// packageCache reports a folder that is a package cache or is in one, such
// as a --projects folder under ~/.cache.
func packageCache(p string) bool {
	slash := filepath.ToSlash(p)
	for _, c := range packageCaches {
		if strings.HasSuffix(slash, "/"+c) || strings.Contains(slash, "/"+c+"/") {
			return true
		}
	}
	return false
}

// addControl adds a file of the controls, up to maxProjectFiles.
func (w *projectWalk) addControl(p string) {
	if w.full {
		return
	}
	if w.added >= maxProjectFiles {
		w.full = true
		log.Warnf("endpoint: --projects %s holds more than %d files to check. vet checks the first %d", w.project, maxProjectFiles, maxProjectFiles)
		return
	}
	w.files.add(p, forControls)
	w.added++
}

// addPackage adds a file that a package extractor reads, up to
// maxPackageFiles. info is the file info of a linked file, or nil.
func (w *projectWalk) addPackage(p string, d fs.DirEntry, info fs.FileInfo) {
	if info == nil {
		var err error
		if info, err = d.Info(); err != nil {
			return
		}
	}
	rel, err := filepath.Rel(w.root, p)
	if err != nil || len(scalibr.Wanted(w.readers, filepath.ToSlash(rel), info)) == 0 {
		return
	}
	if w.packages >= maxPackageFiles {
		w.pkgsFull = true
		log.Warnf("endpoint: --projects %s holds more than %d package files. vet reads the first %d", w.project, maxPackageFiles, maxPackageFiles)
		return
	}
	w.files.add(p, forPackages)
	w.packages++
}

// follow walks the linked config folder p, under the name p, with the
// scope of its parent.
func (w *projectWalk) follow(p string, at scope) error {
	target, err := filepath.EvalSymlinks(p)
	if err != nil || !w.reaches(p, target) {
		return nil
	}
	from, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err != nil {
		return nil
	}
	err = w.links.Follow(from, target, func() error { return w.walk(p, target, w.enter(p, target, at)) })
	if errors.Is(err, extractors.ErrTooManyLinks) {
		log.Warnf("endpoint: %s: %v", p, err)
		return nil
	}
	return err
}

// addLinkedPackage adds the package.json of p, a linked folder at the place
// of a package in node_modules, at its install path. npm installs a
// workspace as such a link. A linked scope folder, such as
// node_modules/@acme, adds the package.json of each package in it. The
// walk does not enter the folder. A workspace in the project holds its own
// node_modules, and the walk reads it at its own path.
func (w *projectWalk) addLinkedPackage(p string, at scope) error {
	if !at.packages || w.pkgsFull || at.in != "node_modules" || !npmFolder(p, filepath.Base(p)) {
		return nil
	}
	ok, err := w.bindLink(p)
	if !ok || err != nil {
		return err
	}
	if !npmScope(p) {
		w.addLinkedManifest(p)
		return nil
	}
	name, err := filepath.Rel(w.root, p)
	if err != nil {
		return nil
	}
	entries, err := w.vol.ReadDir(filepath.ToSlash(name))
	if err != nil {
		return nil
	}
	for _, e := range entries {
		// A package of a linked scope can be a link too, so it gets the
		// same checks and the fence of its own target.
		pkg := filepath.Join(p, e.Name())
		ok, err := w.bindLink(pkg)
		if err != nil {
			return err
		}
		if ok {
			w.addLinkedManifest(pkg)
		}
	}
	return nil
}

// bindLink reports whether the walk reads the package folder p, which can
// be a link, at its install path. It binds p to the fence of its target.
// The Stat of addLinkedManifest goes through the fence and refuses a link
// out of it too. reaches is a second guard that gives a log line.
func (w *projectWalk) bindLink(p string) (bool, error) {
	target, err := filepath.EvalSymlinks(p)
	if err != nil || w.readsAtItsPath(target) || w.readsNoPackages(p, target) || !w.reaches(p, target) {
		return false, nil
	}
	return true, w.vol.bind(w.root, p, target)
}

// addLinkedManifest adds the package.json of the package folder p, read
// through the file system of the artifact.
func (w *projectWalk) addLinkedManifest(p string) {
	manifest := filepath.Join(p, "package.json")
	name, err := filepath.Rel(w.root, manifest)
	if err != nil {
		return
	}
	info, err := w.vol.Stat(filepath.ToSlash(name))
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	w.addPackage(manifest, nil, info)
}

// readsAtItsPath reports a package folder, by its real path, whose
// package.json the audit reads at its own path, so a link to it adds no
// second record. The walk reads a package of a node_modules folder of the
// --projects folder that npmFolder selects, such as a package of the pnpm
// store. installedPackages reads a package of a global npm folder that is
// a child or a scoped child of the folder. The audit does not read a
// package that is deeper, such as one in pkg/dist/node_modules or in the
// node_modules of a global package. The walk sees a folder of the project
// under the --projects name, so the exclusions apply to that name and to
// the real path.
func (w *projectWalk) readsAtItsPath(real string) bool {
	if rel, ok := relUnder(w.real, real); ok && w.walkReads(filepath.Join(w.project, rel), real) && walkSelects(w.real, filepath.ToSlash(rel)) {
		return true
	}
	for _, dir := range w.globalNPM {
		if rel, ok := relUnder(dir, real); ok && globalChild(filepath.ToSlash(rel)) {
			return true
		}
	}
	return false
}

// walkSelects reports a package folder, by its path with "/" from the
// --projects folder root, that the walk reads as an installed npm package.
// No folder above the first node_modules is a folder that the walk skips,
// and npmFolder selects each folder below it. The walk enters a skipped
// name that holds a git repository, as enter does.
func walkSelects(root, rel string) bool {
	parts := strings.Split(rel, "/")
	first := slices.Index(parts, "node_modules")
	if first < 0 || first == len(parts)-1 {
		return false
	}
	dir := root
	for _, part := range parts[:first] {
		dir = filepath.Join(dir, part)
		if installFolders[part] || (projectSkipDirs[part] && !repository(dir)) {
			return false
		}
	}
	p := path.Join(parts[:first+1]...)
	for _, part := range parts[first+1:] {
		p = path.Join(p, part)
		if !npmFolder(filepath.FromSlash(p), part) {
			return false
		}
	}
	return true
}

// walkReads reports a folder of the project, by its name in the walk and
// its real path, that no exclusion of the walk covers.
func (w *projectWalk) walkReads(p, real string) bool {
	return !w.readsNoPackages(p, real) && !w.inMachineFolder(p) && !w.inMachineFolder(real)
}

// inMachineFolder reports a path in a machine package folder. The walk
// skips each machine package folder, so it reads no package under one.
func (w *projectWalk) inMachineFolder(p string) bool {
	for dir := range w.machine {
		if _, ok := relUnder(dir, p); ok {
			return true
		}
	}
	return false
}

// globalChild reports a package folder, by its path with "/" from a global
// npm folder, that installedPackages reads: a child of the folder, or a
// child of a scope folder.
func globalChild(rel string) bool {
	parts := strings.Split(rel, "/")
	switch {
	case len(parts) == 1:
		return !strings.HasPrefix(parts[0], ".") && !strings.HasPrefix(parts[0], "@")
	case len(parts) == 2:
		return strings.HasPrefix(parts[0], "@")
	}
	return false
}

// npmScope reports a scope folder of node_modules, such as
// node_modules/@acme.
func npmScope(p string) bool {
	return strings.HasPrefix(filepath.Base(p), "@") && filepath.Base(filepath.Dir(p)) == "node_modules"
}

// reaches reports whether the walk can read target, the folder that the
// link p names. With --all-users, a link in a fence, such as the home of
// another user, must stay in it.
func (w *projectWalk) reaches(p, target string) bool {
	if w.vol.reaches(w.root, p, target) {
		return true
	}
	log.Warnf("endpoint: %s links out of its fence, so vet does not read it", p)
	return false
}

// repository reports a folder that holds a git repository. A repository
// can have the name of a skipped folder, such as target or venv.
func repository(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".git"))
	return err == nil
}

// CheckProjects returns the absolute path of each --projects folder, or an
// error for a folder that does not exist, is not a folder, or is on another
// volume than home. The audit
// reads files by their path from the root of the file system, so a
// relative path would match no file.
func CheckProjects(home string, dirs []string) ([]string, error) {
	vol := filepath.VolumeName(home)
	out := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, fmt.Errorf("--projects %s: %w", dir, err)
		}
		info, err := os.Stat(abs)
		if err != nil {
			return nil, fmt.Errorf("--projects %s: %w", dir, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("--projects %s: not a folder", dir)
		}
		// The audit reads one file system, the one of the home directory.
		// On Windows a folder on another volume gives no finding at all.
		if v := filepath.VolumeName(abs); !strings.EqualFold(v, vol) {
			return nil, fmt.Errorf("--projects %s: the folder is not on volume %s of the home directory", dir, vol)
		}
		out = append(out, abs)
	}
	return out, nil
}

// projectFile reports a file of a repository that the agent-config or the
// hidden-code controls read, other than a source file.
func projectFile(p string) bool {
	if _, ok := agentfiles.Classify(p); ok {
		return true
	}
	c, ok := hiddencode.Classify(p)
	return ok && c != hiddencode.Source
}

// fsRoot returns the root of the file system that holds path: "/" or a
// Windows volume such as "C:\".
func fsRoot(path string) string {
	if v := filepath.VolumeName(path); v != "" {
		return v + string(filepath.Separator)
	}
	return string(filepath.Separator)
}

func userHomes() ([]string, error) {
	var parents []string
	switch runtime.GOOS {
	case "windows":
		parents = []string{filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")}
	case "darwin":
		parents = []string{"/Users"}
	default:
		parents = []string{"/home"}
	}
	var out []string
	for _, p := range parents {
		entries, err := os.ReadDir(p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		for _, e := range entries {
			switch strings.ToLower(e.Name()) {
			case "shared", "public", "default", "default user", "all users":
				continue
			}
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				out = append(out, filepath.Join(p, e.Name()))
			}
		}
	}
	if runtime.GOOS != "windows" {
		root := "/root"
		if runtime.GOOS == "darwin" {
			root = "/var/root"
		}
		if info, err := os.Stat(root); err == nil && info.IsDir() {
			out = append(out, root)
		}
	}
	return out, nil
}

func sortManifests(ms []*model.Manifest) {
	sort.SliceStable(ms, func(i, j int) bool {
		return ms[i].Path < ms[j].Path || (ms[i].Path == ms[j].Path && ms[i].Extractor < ms[j].Extractor)
	})
}

var _ plugin.Source = (*Source)(nil)
