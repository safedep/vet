package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/gitbase"
	"github.com/safedep/vet/v2/internal/github/actionslock"
	"github.com/safedep/vet/v2/internal/plugins/extractors/scalibr"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// base is the base ref of pull request mode: the manifests that the
// extractors read from the base version of each file, and the git blob
// hash of each of those files.
type base struct {
	manifests map[string]*model.Manifest
	hashes    map[string]plumbing.Hash
	// links tells, for each base link, whether its head path was a link
	// when vet read the base. The base of a link depends on it.
	links map[string]bool
	// locks maps the folder that holds a .github folder to the coverage of
	// its GitHub Actions lockfile.
	locks map[string]actionslock.Coverage
	// lfs holds the object that each base file names when the base holds
	// a Git LFS pointer for it. A checkout with Git LFS holds the object.
	lfs map[string]gitbase.LFSPointer
}

// headMatches reports whether the head file rel has the content of its
// base file, or is the object that the Git LFS pointer of the base names.
func (b *base) headMatches(fsys fs.FS, rel string) (inBase, same bool, err error) {
	hash, inBase := b.hashes[rel]
	if !inBase {
		return false, false, nil
	}
	if same, err = gitbase.SameBlob(fsys, rel, hash); same || err != nil {
		return true, same, err
	}
	p, ok := b.lfs[rel]
	if !ok {
		return true, false, nil
	}
	same, err = p.Matches(fsys, rel)
	return true, same, err
}

// sameLinks reports whether each base link has the head mode that it had
// when vet read the base. A kept base is wrong for a checkout that writes
// a link as a file, or a file as a link.
func (b *base) sameLinks(dir string) bool {
	for rel, link := range b.links {
		if linkAtHead(dir, rel) != link {
			return false
		}
	}
	return true
}

// ErrBaseRefTarget is the usage error of --base-ref on a target that is
// not a git working tree.
func ErrBaseRefTarget() error {
	return app.UsageError("--base-ref needs a git working tree as the target", "Run vet scan in a git repository, or leave out --base-ref.")
}

// BaseRefError maps an error of gitbase.Open to the usage error of
// --base-ref, with its help.
func BaseRefError(err error) error {
	switch {
	case errors.Is(err, gitbase.ErrNotRepository):
		return app.UsageError(fmt.Sprintf("--base-ref: %v", err), "Run vet scan in a git repository, or leave out --base-ref.")
	case errors.Is(err, gitbase.ErrRevision):
		return app.UsageError(fmt.Sprintf("--base-ref %v", err), "Fetch the base branch first, as in: git fetch origin main")
	}
	return err
}

// linkAtHead reports whether the head file rel under dir is a symbolic
// link. Git can check a link out as a regular file that holds the link
// text, as with core.symlinks=false on Windows. The scan then reads the
// link text, so the base keeps the blob of the link text too.
func linkAtHead(dir, rel string) bool {
	info, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(rel)))
	return err == nil && info.Mode()&fs.ModeSymlink != 0
}

// sameAtHead reports whether the file rel under dir has the content of the
// base blob hash.
func sameAtHead(dir, rel string, hash plumbing.Hash) bool {
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	return err == nil && plumbing.ComputeHash(plumbing.BlobObject, data) == hash
}

// loadBase reads the base ref of the git working tree at dir. It writes
// each base file that an extractor wants into a temporary directory and
// extracts it there, so the base gets the same extractors as the head.
func (r *run) loadBase(ctx context.Context, a plugin.Artifact, exs []plugin.Extractor) (*base, error) {
	if a.Kind != plugin.ArtifactDirectory || a.Path == "" {
		return nil, ErrBaseRefTarget()
	}
	tree, err := gitbase.Open(a.Path, r.o.BaseRef)
	if err != nil {
		return nil, BaseRefError(err)
	}
	r.baseCommit = tree.Commit
	hash := &tree.Commit
	cache := r.baseCache(a, *hash, exs)
	if b, ok := cache.load(); ok && b.sameLinks(a.Path) {
		return b, nil
	}
	tmp, err := os.MkdirTemp("", "vet-base-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := os.RemoveAll(tmp); err != nil {
			r.diags.addIn(stageRun, report.DiagnosticWarning, report.CodeDeltaFailed, "delta", err.Error())
		}
	}()

	b := &base{
		manifests: map[string]*model.Manifest{}, hashes: map[string]plumbing.Hash{}, links: map[string]bool{},
		locks: map[string]actionslock.Coverage{}, lfs: map[string]gitbase.LFSPointer{},
	}
	var files []string
	lockFailed := false
	err = tree.Walk(ctx, func(rel string, f *object.File) error {
		if r.skipped(rel) {
			return nil
		}
		if root, ok := actionslock.LockfileRoot(rel); ok && !b.addLock(root, f) {
			lockFailed = true
		}
		hash := f.Hash
		isLink := f.Mode == filemode.Symlink
		headLink := isLink && linkAtHead(a.Path, rel)
		if headLink {
			if target, ok := tree.Resolve(rel, f); ok {
				f, hash = target, target.Hash
			} else {
				// The base blob holds the link text, and a head file can
				// hold the same bytes. The zero hash matches no content,
				// so the link counts as changed.
				hash = plumbing.ZeroHash
			}
		}
		wanted := scalibr.Wanted(exs, rel, blobInfo{name: path.Base(rel), size: f.Size})
		if len(wanted) == 0 || len(scalibr.Sniffed(wanted, rel, f.Reader)) == 0 {
			return nil
		}
		if err := gitbase.WriteBlob(f, filepath.Join(tmp, filepath.FromSlash(rel))); err != nil {
			return err
		}
		b.hashes[rel] = hash
		p, isLFS, err := gitbase.LFSPointerOf(f)
		if err != nil {
			return err
		}
		if isLFS {
			b.lfs[rel] = p
		}
		if isLink {
			b.links[rel] = headLink
		}
		files = append(files, rel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	failed := lockFailed
	for _, rel := range files {
		ms, errs := scalibr.ExtractFile(ctx, scalibr.File{Root: tmp, Path: rel}, exs)
		for _, err := range errs {
			// The head extraction reports an unknown ecosystem once, and
			// the error of a file that the change keeps as it is.
			var skip *scalibr.Skipped
			if errors.As(err, &skip) || unknownPURLType.MatchString(err.Error()) || sameAtHead(a.Path, rel, b.hashes[rel]) {
				continue
			}
			// A base file that vet cannot read has no base manifest, so
			// each package of its head file is added. vet reports more,
			// not less, and says why.
			failed = true
			r.diags.addIn(stageRun, report.DiagnosticWarning, report.CodeDeltaFailed, "delta",
				fmt.Sprintf("read the base of %s: %v. vet compares its packages with an empty base", rel, err))
		}
		for _, m := range ms {
			m.Root = nil
			b.manifests[m.ID] = m
		}
	}
	if failed {
		// The next run tries the base again, and does not keep the error.
		return b, nil
	}
	if err := cache.save(b); err != nil {
		// A base that vet cannot keep costs one more extraction next time.
		r.diags.addIn(stageRun, report.DiagnosticWarning, report.CodeDeltaFailed, "delta", "keep the base extraction: "+err.Error())
	}
	return b, nil
}

// addLock records the coverage of a base lockfile. GitHub reads the
// lockfile as a regular file of the commit. A base lockfile that vet
// cannot parse locked nothing, so the change can reduce nothing. addLock
// is false when git cannot give the content, so vet does not keep the base.
func (b *base) addLock(root string, f *object.File) bool {
	if (f.Mode != filemode.Regular && f.Mode != filemode.Executable) || f.Size > actionslock.MaxSize {
		return true
	}
	data, err := f.Contents()
	if err != nil {
		return false
	}
	if l, err := actionslock.Parse([]byte(data)); err == nil {
		b.locks[root] = l.Coverage()
	}
	return true
}

// unlocked returns the workflow paths that the base lockfile locks a key for
// and the head lockfile does not. The workflow file can stay the same, and
// its step then runs unlocked.
func (b *base) unlocked(fsys fs.FS) map[string]bool {
	out := map[string]bool{}
	for root, coverage := range b.locks {
		head, err := actionslock.Read(fsys, root)
		if err != nil {
			// A head lockfile that vet cannot read locks nothing.
			head = nil
		}
		for _, w := range coverage.Lost(head.Coverage()) {
			out[path.Join(root, w)] = true
		}
	}
	return out
}

// skipped reports a path under a skipped or an excluded directory.
func (r *run) skipped(rel string) bool {
	for _, part := range strings.Split(path.Dir(rel), "/") {
		if skipDirs[part] {
			return true
		}
	}
	return r.excluded(rel)
}

// blobInfo is the file info of a base file for FileRequired.
type blobInfo struct {
	name string
	size int64
}

func (b blobInfo) Name() string     { return b.name }
func (b blobInfo) Size() int64      { return b.size }
func (blobInfo) Mode() fs.FileMode  { return 0o644 }
func (blobInfo) ModTime() time.Time { return time.Time{} }
func (blobInfo) IsDir() bool        { return false }
func (blobInfo) Sys() any           { return nil }

// diff marks the change of each package of the head manifest against the
// base manifest of the same id, and adds the packages that the base had
// and the head does not have as removed (decisions P4).
func diff(head, baseM *model.Manifest, fileChanged bool) {
	if baseM == nil {
		head.Change = model.ChangeAdded
		for _, p := range head.Packages {
			p.Change = model.ChangeAdded
		}
		return
	}
	exact := map[model.PackageKey]*model.Package{}
	baseVersions := map[model.PackageKey][]model.PackageVersion{}
	for _, p := range baseM.Packages {
		exact[p.ID.Key()] = p
		baseVersions[p.ID.NameKey()] = append(baseVersions[p.ID.NameKey()], p.ID)
	}
	inHead := map[model.PackageKey]bool{}
	for _, p := range head.Packages {
		inHead[p.ID.Key()] = true
	}
	changed := fileChanged
	replaced := map[model.PackageKey]bool{}
	for _, p := range head.Packages {
		base := exact[p.ID.Key()]
		switch prev, ok := previousVersion(p.ID, baseVersions[p.ID.NameKey()], inHead); {
		case base != nil && sourceChanged(base, p):
			// The same version from another URL, with another hash or
			// with no hash: the lockfile can now install other code
			// under the same name and version.
			p.Change = model.ChangeModified
			p.PreviousResolved = base.Resolved
			p.PreviousIntegrity = base.Integrity
		case base != nil && (base.Dev != p.Dev || base.Direct != p.Direct):
			// The change makes a dev dependency a runtime one, or the
			// reverse, or a transitive one direct. A rule on dev or on
			// direct must see the package.
			p.Change = model.ChangeModified
		case base != nil:
			p.Change = model.ChangeUnchanged
		case ok:
			replaced[prev.Key()] = true
			p.PreviousVersion = prev.RawVersion()
			// With no order, such as the git ref of an action, the change is
			// an upgrade: vet does not claim a downgrade that it cannot see.
			p.Change = model.ChangeUpgraded
			if c, err := p.ID.Compare(prev); err == nil && c < 0 {
				p.Change = model.ChangeDowngraded
			}
		default:
			p.Change = model.ChangeAdded
		}
		changed = changed || p.Change != model.ChangeUnchanged
	}
	// A base version is removed when the head does not have it and no head
	// version replaced it, so foo@1 is removed when the head keeps only
	// foo@2 of a base with both.
	for _, p := range baseM.Packages {
		if !inHead[p.ID.Key()] && !replaced[p.ID.Key()] {
			head.Packages = append(head.Packages, &model.Package{ID: p.ID, Direct: p.Direct, Dev: p.Dev, Change: model.ChangeRemoved})
			changed = true
		}
	}
	head.Change = model.ChangeUnchanged
	if changed {
		head.Change = model.ChangeModified
	}
}

// previousVersion returns the base version that a head version replaces:
// the highest base version below it, else the lowest above it, under the
// order of the ecosystem. With no order, it returns the first base version.
// A base version that the head still has replaces nothing, so a lockfile
// with two versions of a package compares each with the right one.
func previousVersion(version model.PackageVersion, base []model.PackageVersion, inHead map[model.PackageKey]bool) (model.PackageVersion, bool) {
	var below, above, unordered model.PackageVersion
	for _, v := range base {
		if inHead[v.Key()] {
			continue
		}
		c, err := version.Compare(v)
		switch {
		case err != nil:
			if unordered.IsZero() {
				unordered = v
			}
		case c > 0:
			if below.IsZero() || less(below, v) {
				below = v
			}
		case above.IsZero() || less(v, above):
			above = v
		}
	}
	for _, v := range []model.PackageVersion{below, above, unordered} {
		if !v.IsZero() {
			return v, true
		}
	}
	return model.PackageVersion{}, false
}

// less reports a version below another under the order of the ecosystem.
func less(a, b model.PackageVersion) bool {
	c, err := a.Compare(b)
	return err == nil && c < 0
}

// declaringFile maps a lockfile to the manifest file next to it.
var declaringFile = map[string]string{
	"package-lock.json": "package.json",
	"yarn.lock":         "package.json",
	"pnpm-lock.yaml":    "package.json",
	"bun.lock":          "package.json",
	"uv.lock":           "pyproject.toml",
	"poetry.lock":       "pyproject.toml",
	"pdm.lock":          "pyproject.toml",
	"Pipfile.lock":      "Pipfile",
	"Cargo.lock":        "Cargo.toml",
	"Gemfile.lock":      "Gemfile",
	"composer.lock":     "composer.json",
}

// lockfileOnly reports a changed lockfile whose manifest file is in the
// base and has not changed.
func lockfileOnly(fsys fs.FS, rel string, b *base) (bool, error) {
	decl, ok := declaringFile[path.Base(rel)]
	if !ok {
		return false, nil
	}
	sibling := path.Join(path.Dir(rel), decl)
	hash, inBase := b.hashes[sibling]
	if !inBase {
		return false, nil
	}
	if _, err := fs.Stat(fsys, sibling); err != nil {
		return false, nil
	}
	return gitbase.SameBlob(fsys, sibling, hash)
}

// sourceChanged reports a lockfile entry whose download URL, checksum or
// local mark changed with no version change. A removed checksum is a
// change, since it turns off the check of the archive.
func sourceChanged(base, head *model.Package) bool {
	return base.Resolved != head.Resolved || base.Integrity != head.Integrity && base.Integrity != "" ||
		base.Local != head.Local
}

// removed returns the base manifests that the head does not have, with
// every package removed.
func (b *base) removed(seen map[string]bool) []*model.Manifest {
	var out []*model.Manifest
	for id, m := range b.manifests {
		if seen[id] {
			continue
		}
		m.Change = model.ChangeRemoved
		for _, p := range m.Packages {
			p.Change = model.ChangeRemoved
		}
		m.Graph = nil
		out = append(out, m)
	}
	return out
}

// commitRemoved commits each removed manifest as its own unit.
func (r *run) commitRemoved(ctx context.Context, a plugin.Artifact, ms []*model.Manifest) error {
	for _, m := range ms {
		key := a.Key + "::removed::" + m.Path + "::" + m.Extractor
		if err := r.res.Scan.CommitArtifact(ctx, state.ArtifactRecord{Key: key, Kind: "removed", Path: m.Path}, []*model.Manifest{m}); err != nil {
			return err
		}
	}
	return nil
}

// introduced reports whether a finding is about something that the change
// adds or modifies. Pull request mode keeps only these findings.
func introduced(f finding.Finding, m *model.Manifest) bool {
	switch f.Subject.Kind {
	case finding.SubjectPackage:
		if f.Subject.Package == nil {
			return false
		}
		id, err := f.Subject.Package.PackageVersion()
		if err != nil {
			return false
		}
		if p := m.Package(id); p != nil {
			return p.Change.Introduces()
		}
		return false
	case finding.SubjectFile, finding.SubjectManifest:
		return m.Change.Introduces() || f.Change.Introduces() || otherFileChanged(f, m)
	}
	return true
}

// otherFileChanged reports a finding on a file other than the file of the
// manifest when the change adds or edits that file. The change of the
// manifest says nothing about such a file. A control that knows which signs
// the change brings in sets the change of the finding in place of this
// check, such as the hidden-code control on a file that a build config
// loads. A file that vet cannot read at the head or at the base counts as
// changed, so vet reports more, not less.
func otherFileChanged(f finding.Finding, m *model.Manifest) bool {
	if f.Subject.Kind != finding.SubjectFile || f.Locus == nil || f.Locus.Path == m.Path || m.Root == nil || m.Base == nil {
		return false
	}
	head, err := fs.ReadFile(m.Root, f.Locus.Path)
	if err != nil {
		return true
	}
	base, err := fs.ReadFile(m.Base, f.Locus.Path)
	return err != nil || !bytes.Equal(head, base)
}
