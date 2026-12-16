package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/safedep/vet/v2/internal/pathglob"
	"github.com/safedep/vet/v2/internal/plugins/extractors"
	"github.com/safedep/vet/v2/internal/plugins/extractors/installed"
	"github.com/safedep/vet/v2/internal/plugins/extractors/scalibr"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// skipDirs are the directories that a code scan does not walk. Their
// packages come from the lockfiles of the project. A scan that reads
// installed packages walks node_modules.
var skipDirs = map[string]bool{".git": true, "node_modules": true}

// unknownPURLType matches the error of model.ParsePURL for a PURL type
// outside the ecosystems of vet, and takes the type.
var unknownPURLType = regexp.MustCompile(regexp.QuoteMeta(model.ErrUnknownEcosystem.Error()) + `: PURL type "([^"]+)"`)

// extract walks each artifact and commits the manifests of each file. A
// file that has not changed since a stopped run keeps its manifests.
func (r *run) extract(ctx context.Context, artifacts []plugin.Artifact) error {
	scan := r.res.Scan
	if r.res.Continued {
		if err := scan.MarkArtifactsStale(ctx); err != nil {
			return err
		}
	}
	done := 0
	for _, a := range artifacts {
		if err := r.extractSourced(ctx, a); err != nil {
			return err
		}
		var err error
		switch {
		case a.Kind == plugin.ArtifactPURL:
			err = r.extractPURL(ctx, a)
		case a.Kind == plugin.ArtifactEndpoint && len(a.Include) == 0:
			// An endpoint root is a whole file system. The engine reads
			// only the files that the source names.
		default:
			err = r.extractFiles(ctx, a, &done)
		}
		if err != nil {
			return err
		}
	}
	_, err := scan.DropStaleArtifacts(ctx)
	return err
}

// extractSourced commits the manifests, the inventory and the diagnostics
// that the source read itself. Each manifest commits as its own artifact, keyed by its
// path, so a continued scan revives it like an extracted file.
func (r *run) extractSourced(ctx context.Context, a plugin.Artifact) error {
	scan := r.res.Scan
	for _, d := range a.Diagnostics {
		c := *d
		r.diags.putIn(stageRun, &c)
	}
	for _, m := range a.Manifests {
		rec := state.ArtifactRecord{Key: a.Key + "::source::" + m.Path, Kind: string(a.Kind), Path: m.Path}
		if err := scan.CommitArtifact(ctx, rec, []*model.Manifest{m}); err != nil {
			return err
		}
	}
	if a.Kind == plugin.ArtifactEndpoint {
		if err := scan.SetEndpointHomes(ctx, state.EndpointHomes{Root: a.Path, Homes: a.Homes}); err != nil {
			return err
		}
	} else if len(a.Inventory) == 0 {
		return nil
	}
	return scan.ReplaceInventory(ctx, a.Inventory)
}

func (r *run) extractPURL(ctx context.Context, a plugin.Artifact) error {
	id, err := model.ParsePURL(a.PURL)
	if err != nil {
		return err
	}
	m := &model.Manifest{
		ID: model.ManifestID(a.PURL, "purl"), Path: a.PURL, Ecosystem: id.Ecosystem(), Kind: model.ManifestKindPURL,
		Packages: []*model.Package{{ID: id, Direct: true}},
	}
	return r.res.Scan.CommitArtifact(ctx, state.ArtifactRecord{Key: a.Key, Kind: string(a.Kind), Path: a.PURL}, []*model.Manifest{m})
}

func (r *run) extractFiles(ctx context.Context, a plugin.Artifact, done *int) (err error) {
	exs, err := r.o.Extractors(a.Kind)
	if err != nil {
		return err
	}
	fsys, release, err := artifactFS(a)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, release()) }()
	var d *delta
	if r.o.BaseRef != "" {
		b, err := r.loadBase(ctx, a, exs)
		if err != nil {
			return err
		}
		d = &delta{base: b, seen: map[string]bool{}}
		if r.o.TrustActionsLock {
			d.unlocked = b.unlocked(fsys)
		}
	}
	controlOnly := controlOnlyExtractors(a, exs)
	visit := func(rel string, info fs.FileInfo) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		use := exs
		if e, ok := controlOnly[rel]; ok {
			use = e
		}
		if err := r.extractFile(ctx, a, fsys, rel, info, use, d); err != nil {
			return err
		}
		*done++
		r.o.Observer.Walk(rel)
		r.o.Observer.Progress(StageExtract, *done, 0)
		return nil
	}

	if len(a.Include) > 0 {
		for _, rel := range a.Include {
			if err := ctx.Err(); err != nil {
				return err
			}
			info, err := fs.Stat(fsys, rel)
			if err != nil {
				if a.Kind != plugin.ArtifactEndpoint {
					return err
				}
				// An endpoint file can go away after the source found it, or the
				// fence of a home can refuse it. The audit reads the other files.
				r.diags.addIn(stageRun, report.DiagnosticWarning, report.CodeExtractFailed, "walk", rel+": "+readError(err))
				continue
			}
			if err := visit(rel, info); err != nil {
				return err
			}
		}
		return nil
	}

	if err := r.walk(fsys, a, slices.ContainsFunc(exs, scalibr.ReadsInstalled), visit); err != nil {
		return err
	}
	if d != nil {
		return r.commitRemoved(ctx, a, d.base.removed(d.seen))
	}
	return nil
}

// controlOnlyExtractors maps each ControlOnly path of the artifact to the
// extractors whose controls read the file itself. No package extractor
// reads such a file.
func controlOnlyExtractors(a plugin.Artifact, exs []plugin.Extractor) map[string][]plugin.Extractor {
	if len(a.ControlOnly) == 0 {
		return nil
	}
	fileOnly := slices.DeleteFunc(slices.Clone(exs), func(e plugin.Extractor) bool { return !scalibr.ReadsFileOnly(e) })
	out := make(map[string][]plugin.Extractor, len(a.ControlOnly))
	for _, rel := range a.ControlOnly {
		out[rel] = fileOnly
	}
	return out
}

// artifactFS returns the file system that the engine reads an artifact
// from. An endpoint reads each file through its Root, which keeps a file
// under the home of another user inside that home. The other artifacts on
// disk read their folder.
func artifactFS(a plugin.Artifact) (fs.FS, func() error, error) {
	if a.Kind == plugin.ArtifactEndpoint && a.Root != nil {
		return scalibr.FileSystem("", a.Root)
	}
	return scalibr.FileSystem(a.Path, a.Root)
}

// delta is the state of pull request mode during the walk.
type delta struct {
	base *base
	seen map[string]bool
	// unlocked holds the workflow paths that the change no longer locks a
	// step for.
	unlocked map[string]bool
}

func (r *run) walk(fsys fs.FS, a plugin.Artifact, readsInstalled bool, visit func(string, fs.FileInfo) error) error {
	systemDir := systemDirs(a)
	linked := linkedFiles(a)
	var links extractors.Links
	var walkFn fs.WalkDirFunc
	walkFn = func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			// An unreadable directory does not stop the scan.
			r.diags.addIn(stageRun, report.DiagnosticWarning, report.CodeExtractFailed, "walk", readError(err))
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p == "." {
			if systemDir(p) {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if r.excluded(p) || systemDir(p) {
				return fs.SkipDir
			}
			if !readsInstalled && a.Kind == plugin.ArtifactDirectory && installed.IsInstallDir(d.Name()) && r.res.Installed == "" {
				r.res.Installed = p
			}
			if skipDir(a, d.Name(), readsInstalled) {
				return fs.SkipDir
			}
			return nil
		}
		if r.excluded(p) {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			info, target, from, ok := linked(p)
			switch {
			case !ok:
				return nil
			case !info.IsDir():
				return visit(p, info)
			case !extractors.FollowsLink(d.Name()):
				return nil
			}
			err := links.Follow(from, target, func() error { return fs.WalkDir(fsys, p, walkFn) })
			if errors.Is(err, extractors.ErrTooManyLinks) {
				r.diags.addIn(stageRun, report.DiagnosticWarning, report.CodeExtractFailed, "walk", p+": "+err.Error())
				return nil
			}
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		return visit(p, info)
	}
	return fs.WalkDir(fsys, ".", walkFn)
}

// linkedFiles returns a function that gives the file info and the real path
// of the target of a symbolic link, when the target is a regular file or a
// folder inside the directory artifact, and the real path of the folder that
// holds the link. An editor follows a link such as .vscode/tasks.json to a
// file of the repository, so the scan reads the target too. A link that
// leaves the artifact gives false.
func linkedFiles(a plugin.Artifact) func(rel string) (info fs.FileInfo, target, from string, ok bool) {
	root, err := filepath.EvalSymlinks(a.Path)
	if a.Kind != plugin.ArtifactDirectory || a.Path == "" || err != nil {
		return func(string) (fs.FileInfo, string, string, bool) { return nil, "", "", false }
	}
	return func(rel string) (fs.FileInfo, string, string, bool) {
		link := filepath.Join(root, filepath.FromSlash(rel))
		target, err := filepath.EvalSymlinks(link)
		if err != nil {
			return nil, "", "", false
		}
		in, err := filepath.Rel(root, target)
		if err != nil || in == ".." || strings.HasPrefix(in, ".."+string(filepath.Separator)) {
			return nil, "", "", false
		}
		info, err := os.Stat(target)
		if err != nil || (!info.Mode().IsRegular() && !info.IsDir()) {
			return nil, "", "", false
		}
		from, err := filepath.EvalSymlinks(filepath.Dir(link))
		if err != nil {
			return nil, "", "", false
		}
		return info, target, from, true
	}
}

// skipDir reports a directory of a directory artifact that the walk does
// not enter.
func skipDir(a plugin.Artifact, name string, readsInstalled bool) bool {
	if a.Kind != plugin.ArtifactDirectory || !skipDirs[name] {
		return false
	}
	return name != "node_modules" || !readsInstalled
}

// excluded matches a path against the exclude patterns.
func (r *run) excluded(p string) bool {
	return slices.ContainsFunc(r.o.Exclude, func(pat string) bool { return pathglob.Match(pat, p) })
}

func (r *run) extractFile(ctx context.Context, a plugin.Artifact, fsys fs.FS, rel string, info fs.FileInfo, exs []plugin.Extractor, d *delta) error {
	wanted := scalibr.Wanted(exs, rel, info)
	if len(wanted) == 0 && a.Kind == plugin.ArtifactSBOM {
		// The user named the file as an SBOM, so its name does not matter.
		wanted = sbomExtractors(exs)
	}
	if len(wanted) == 0 {
		return nil
	}

	scan := r.res.Scan
	key := a.Key + "::" + rel
	prev, err := scan.Artifact(ctx, key)
	if err != nil {
		return err
	}
	// A workflow that the change unlocks gets its change again, because its
	// file can stay the same while the lockfile changes.
	if prev != nil && prev.Status != state.ArtifactPending && prev.Size == info.Size() && prev.MTime.Equal(info.ModTime().Truncate(time.Millisecond)) &&
		(d == nil || !d.unlocked[rel]) {
		if d != nil {
			// The saved manifests already carry their change against the base.
			for _, e := range wanted {
				d.seen[model.ManifestID(rel, e.Name())] = true
			}
		}
		return scan.ReviveArtifact(ctx, key)
	}

	// An extractor that keeps a file only for some first bytes decides
	// before vet extracts or hashes the file.
	wanted = scalibr.Sniffed(wanted, rel, func() (io.ReadCloser, error) { return fsys.Open(rel) })
	ms, errs := scalibr.Extract(ctx, scalibr.Input{FS: fsys, Root: a.Path, Path: rel, Info: info}, wanted)
	if err := ctx.Err(); err != nil {
		return err
	}
	var inBase, same bool
	if d != nil && len(wanted) > 0 {
		if inBase, same, err = d.base.headMatches(fsys, rel); err != nil {
			return err
		}
	}
	for _, e := range errs {
		r.extractError(e, fileChange(d != nil, inBase, same))
	}
	if a.Kind == plugin.ArtifactEndpoint {
		// An endpoint file keeps its absolute path in the report. rootOf
		// reads it from the operating system.
		for _, m := range ms {
			m.Path = filepath.ToSlash(filepath.Join(a.Path, filepath.FromSlash(rel)))
		}
	}
	if d != nil {
		for _, m := range ms {
			diff(m, d.base.manifests[m.ID], !same)
			if inBase && d.base.manifests[m.ID] == nil {
				// The base file gave no manifest, such as a clean file of the
				// hidden-code extractor, but the file was there.
				m.Change = fileChange(true, inBase, same)
			}
			if m.Kind == model.ManifestKindWorkflow && m.Change == model.ChangeUnchanged && d.unlocked[m.Path] {
				// A change to the lockfile alone unlocks a step of the
				// workflow, so pull request mode reports its findings.
				m.Change = model.ChangeModified
			}
			d.seen[m.ID] = true
		}
		if !same && inBase {
			only, err := lockfileOnly(fsys, rel, d.base)
			if err != nil {
				return err
			}
			for _, m := range ms {
				m.LockfileOnly = only && m.Kind == model.ManifestKindLockfile
			}
		}
	}
	if err := r.graph(ctx, ms); err != nil {
		return err
	}
	if len(ms) == 0 && len(errs) == 0 && prev == nil {
		// A file that gives no manifest needs no record: a record costs a
		// transaction, and a continued scan reads the file again at little
		// cost. A file with a record commits, so that its old manifests go.
		return nil
	}
	return scan.CommitArtifact(ctx, state.ArtifactRecord{
		Key: key, Kind: string(a.Kind), Path: rel, Size: info.Size(), MTime: info.ModTime(),
	}, ms)
}

// graph asks the graphers for the graph of each manifest that its
// extractor gives with none. The first graph wins.
func (r *run) graph(ctx context.Context, ms []*model.Manifest) error {
	for _, m := range ms {
		for _, e := range r.o.Enrichers {
			if m.Graph != nil {
				break
			}
			gr, ok := e.Plugin.(plugin.Grapher)
			if !ok {
				continue
			}
			g, err := gr.Graph(ctx, m)
			if err != nil {
				return fmt.Errorf("graph of %s: %w", m.Path, err)
			}
			m.Graph = g
		}
	}
	return nil
}

// fileChange is the change of a file against the base, or none outside
// pull request mode.
func fileChange(delta, inBase, same bool) model.Change {
	switch {
	case !delta:
		return model.ChangeNone
	case !inBase:
		return model.ChangeAdded
	case same:
		return model.ChangeUnchanged
	}
	return model.ChangeModified
}

func (r *run) extractError(err error, change model.Change) {
	var skip *scalibr.Skipped
	if errors.As(err, &skip) {
		r.diags.put(&report.Diagnostic{Level: report.DiagnosticWarning, Code: skip.Code, Component: "extract", Message: skip.Message, Change: change})
		return
	}
	// gap G3: the OS packages of an image (deb, apk, rpm) and ecosystems
	// such as Conan or Hex have no vet ecosystem and no Insights v2 data.
	// The scan skips them with one diagnostic for each ecosystem.
	if m := unknownPURLType.FindStringSubmatch(err.Error()); m != nil {
		r.diags.add(report.DiagnosticWarning, report.CodeUnknownEcosystem, "extract",
			fmt.Sprintf("vet has no data for the %s ecosystem, so it skips its packages", m[1]))
		return
	}
	r.diags.put(&report.Diagnostic{
		Level: report.DiagnosticWarning, Code: report.CodeExtractFailed, Component: "extract", Message: readError(err), Change: change,
	})
}

// permissionDenied is the one message of every path that the user cannot
// read, so the diagnostics collapse into one with a count. A scan of a
// root file system meets many.
const permissionDenied = "vet skipped the paths that the user cannot read"

func readError(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return permissionDenied
	}
	return err.Error()
}

func sbomExtractors(exs []plugin.Extractor) []plugin.Extractor {
	var out []plugin.Extractor
	for _, e := range exs {
		if strings.HasPrefix(e.Name(), "sbom/") {
			out = append(out, e)
		}
	}
	return out
}
