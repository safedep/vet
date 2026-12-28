// Package gitbase reads the base commit of a git working tree, for pull
// request mode: the files of the base ref under a directory, and whether a
// head file still has the content of its base blob. It also reads the HEAD
// and the origin of the working tree, for the report header.
package gitbase

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/safedep/dry/log"
)

var (
	// ErrNotRepository reports a directory that is not in a git repository.
	ErrNotRepository = errors.New("not in a git repository")
	// ErrRevision reports a base ref that the repository does not have.
	ErrRevision = errors.New("unknown revision")
	// ErrNotRegular reports a base entry that is a symbolic link or a
	// submodule. vet does not follow it.
	ErrNotRegular = errors.New("not a regular file or directory")
)

// Tree is the tree of the base commit, seen from a directory of the
// working tree.
type Tree struct {
	// Commit is the base commit.
	Commit plumbing.Hash
	tree   *object.Tree
	// prefix is the path of the directory in the repository, with a
	// trailing "/", or "" for the repository root.
	prefix string
	// root is the root of the working tree, with its symbolic links
	// resolved.
	root string
}

// Open resolves rev in the repository of dir.
func Open(dir, rev string) (*Tree, error) {
	repo, root, prefix, err := workTree(dir)
	if err != nil {
		return nil, err
	}
	hash, err := repo.ResolveRevision(plumbing.Revision(rev))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrRevision, rev, err)
	}
	commit, err := repo.CommitObject(*hash)
	if err != nil {
		return nil, err
	}
	tree, err := commit.Tree()
	if err != nil {
		return nil, err
	}
	return &Tree{Commit: *hash, tree: tree, prefix: prefix, root: root}, nil
}

// workTree opens the repository of dir. It returns the root of the working
// tree, with its symbolic links resolved, and the prefix of dir in it.
func workTree(dir string) (*gogit.Repository, string, string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, "", "", err
	}
	// A working tree of git worktree add keeps its refs and its config in
	// the common directory of the main working tree.
	repo, err := gogit.PlainOpenWithOptions(dir, &gogit.PlainOpenOptions{DetectDotGit: true, EnableDotGitCommonDir: true})
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: %s: %v", ErrNotRepository, dir, err)
	}
	wt, err := repo.Worktree()
	if err != nil {
		return nil, "", "", err
	}
	root, err := filepath.EvalSymlinks(wt.Filesystem.Root())
	if err != nil {
		return nil, "", "", err
	}
	prefix, err := repoPrefix(root, dir)
	if err != nil {
		return nil, "", "", err
	}
	return repo, root, prefix, nil
}

// Head is the commit that the working tree of a directory checks out.
type Head struct {
	// Ref is refs/heads/<branch>, or "" when HEAD is detached.
	Ref string
	// SHA is the commit of HEAD, or "" in a repository with no commit.
	SHA string
	// Origin is the URL of the origin remote as the git config holds it.
	// It can hold a token.
	Origin string
	// RepoPath is the path of the directory in the repository, with "/"
	// between the parts, or "" for the root.
	RepoPath string
}

// ReadHead reads the HEAD and the origin of the repository of dir. A
// directory that a symbolic link puts outside the working tree is not in
// the repository.
func ReadHead(dir string) (Head, error) {
	repo, _, prefix, err := workTree(dir)
	if err != nil {
		return Head{}, err
	}
	h := Head{RepoPath: strings.TrimSuffix(prefix, "/")}
	if h.RepoPath != "" && !filepath.IsLocal(filepath.FromSlash(h.RepoPath)) {
		return Head{}, fmt.Errorf("%w: %s is outside the working tree", ErrNotRepository, dir)
	}
	ref, err := repo.Head()
	switch {
	case errors.Is(err, plumbing.ErrReferenceNotFound):
	case err != nil:
		return Head{}, err
	default:
		h.SHA = ref.Hash().String()
		if ref.Name().IsBranch() {
			h.Ref = ref.Name().String()
		}
	}
	remote, err := repo.Remote("origin")
	switch {
	case errors.Is(err, gogit.ErrRemoteNotFound):
	case err != nil:
		return Head{}, err
	case len(remote.Config().URLs) > 0:
		h.Origin = remote.Config().URLs[0]
	}
	return h, nil
}

// Root returns the root of the working tree, with its symbolic links
// resolved.
func (t *Tree) Root() string { return t.root }

// RepoFS returns the base tree of the whole repository, not only of the
// directory, as a read-only file system.
func (t *Tree) RepoFS() fs.FS {
	return treeFS{t: &Tree{Commit: t.Commit, tree: t.tree, root: t.root}}
}

// ErrLink is the error of a path that goes through a symbolic link in the
// working tree. A change can add such a link, so its target is not the
// path that the base has.
var ErrLink = errors.New("the path goes through a symbolic link in the working tree")

// RepoPath returns the path of p relative to the root of the working
// tree, in "/" form. It resolves the symbolic links of the directories
// above the working tree, and fails with ErrLink on a link in it. A part
// of p that the working tree does not have, such as a directory that the
// change deletes, has no link to resolve. It is false when p is outside
// the working tree.
func (t *Tree) RepoPath(p string) (string, bool, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", false, err
	}
	vol := filepath.VolumeName(abs)
	cur := vol + string(filepath.Separator)
	parts := strings.Split(strings.TrimPrefix(abs[len(vol):], string(filepath.Separator)), string(filepath.Separator))
	for i, part := range parts {
		next := filepath.Join(cur, part)
		info, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			cur = filepath.Join(append([]string{cur}, parts[i:]...)...)
			break
		}
		if err != nil {
			return "", false, err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			if t.inside(cur) {
				return "", false, ErrLink
			}
			if next, err = filepath.EvalSymlinks(next); err != nil {
				return "", false, err
			}
		}
		cur = next
	}
	rel, err := filepath.Rel(t.root, cur)
	if err != nil || !filepath.IsLocal(rel) {
		return "", false, nil
	}
	return filepath.ToSlash(rel), true, nil
}

// inside reports whether dir is the root of the working tree or a
// directory in it.
func (t *Tree) inside(dir string) bool {
	rel, err := filepath.Rel(t.root, dir)
	return err == nil && (rel == "." || filepath.IsLocal(rel))
}

// Walk calls fn with each base file under the directory, with its path
// relative to the directory, in "/" form.
func (t *Tree) Walk(ctx context.Context, fn func(rel string, f *object.File) error) error {
	return t.tree.Files().ForEach(func(f *object.File) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, ok := strings.CutPrefix(f.Name, t.prefix)
		if !ok || rel == "" {
			return nil
		}
		if !localPath(rel) {
			log.Warnf("gitbase: skipped the base file %q, which is not a local path", rel)
			return nil
		}
		return fn(rel, f)
	})
}

// maxLinks is the longest chain of symbolic links that Resolve follows, as
// filepath.EvalSymlinks does for a link in the working tree.
const maxLinks = 255

// maxLinkText is the longest link text that Resolve reads, the PATH_MAX of
// Linux. Git keeps a blob of any size for a link, so the limit keeps a
// crafted link out of memory.
const maxLinkText = 4096

// Resolve returns the file that the scan reads for a base file. The scan
// reads a symbolic link of the working tree through to its target, so a
// base link reads as its target too. The target must be a regular file
// inside the directory, as the scan requires of a link in the working
// tree. Resolve is false for any other link: one that leaves the
// directory, a missing target, a directory, a submodule, a loop, or a link
// text that goes through another link.
func (t *Tree) Resolve(rel string, f *object.File) (*object.File, bool) {
	ok := false
	for links := 0; ; links++ {
		if f.Mode != filemode.Symlink {
			return f, f.Mode.IsFile()
		}
		if links == maxLinks || f.Size > maxLinkText {
			return nil, false
		}
		text, err := f.Contents()
		if err != nil || path.IsAbs(text) {
			return nil, false
		}
		if rel, ok = t.linkPath(path.Dir(rel), text); !ok {
			return nil, false
		}
		if f, err = t.tree.File(t.prefix + rel); err != nil {
			return nil, false
		}
	}
}

// linkPath returns the path that a link text in dir names. It applies each
// part of the text in order, as the operating system does. path.Join would
// drop "alias/.." from the text, but the operating system goes into the
// target of the link alias first. So each part before the last must be a
// directory of the tree, not a link.
func (t *Tree) linkPath(dir, text string) (string, bool) {
	parts := strings.Split(text, "/")
	cur := dir
	for i, part := range parts {
		switch part {
		case "", ".":
			continue
		case "..":
			if cur == "." {
				return "", false
			}
			cur = path.Dir(cur)
			continue
		}
		cur = path.Join(cur, part)
		if i < len(parts)-1 {
			e, err := t.tree.FindEntry(t.prefix + cur)
			if err != nil || e.Mode != filemode.Dir {
				return "", false
			}
		}
	}
	return cur, localPath(cur)
}

// localPath reports whether a tree path stays inside the directory that a
// caller writes it to. go-git rejects ".." in a tree entry today. vet
// checks again, so that no future version of go-git can make a base file
// escape the temporary directory.
func localPath(rel string) bool {
	return fs.ValidPath(rel) && filepath.IsLocal(filepath.FromSlash(rel))
}

// repoPrefix returns the path of dir in the repository, with "/" and a
// trailing "/", or "" for the repository root. root has its symbolic links
// resolved.
func repoPrefix(root, dir string) (string, error) {
	d, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, d)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return "", nil
	}
	return filepath.ToSlash(rel) + "/", nil
}

// WriteBlob writes the content of a base file to dst.
func WriteBlob(f *object.File, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	rd, err := f.Reader()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return errors.Join(err, rd.Close())
	}
	_, err = io.Copy(out, rd)
	return errors.Join(err, out.Close(), rd.Close())
}

// SameBlob reports whether a head file has the content of a base blob.
// Git can check a file out with CRLF line ends and store it with LF
// (core.autocrlf), so the file also matches when its LF form does.
//
// The scan reads a symbolic link through, and the base keeps the blob of
// the target of a link that Resolve follows. So a link matches only when
// the scan reads the same bytes at the head and at the base. A link that
// Resolve does not follow keeps a hash that no content matches, so it
// counts as changed.
func SameBlob(fsys fs.FS, rel string, base plumbing.Hash) (bool, error) {
	var crlf crlfCounter
	sum, err := hashBlob(fsys, rel, 0, func(w io.Writer) io.Writer { return io.MultiWriter(w, &crlf) })
	if err != nil || sum == base || crlf.n == 0 {
		return sum == base, err
	}
	sum, err = hashBlob(fsys, rel, crlf.n, func(w io.Writer) io.Writer { return &lfWriter{w: w} })
	return sum == base, err
}

// hashBlob returns the git blob hash of a file. It reads the file as a
// stream, so a model file of some GiB does not go into memory. less is
// the count of bytes that wrap drops from the file.
func hashBlob(fsys fs.FS, rel string, less int64, wrap func(io.Writer) io.Writer) (plumbing.Hash, error) {
	f, err := fsys.Open(rel)
	if err != nil {
		return plumbing.ZeroHash, err
	}
	info, err := f.Stat()
	if err != nil {
		return plumbing.ZeroHash, errors.Join(err, f.Close())
	}
	h := plumbing.NewHasher(plumbing.BlobObject, info.Size()-less)
	w := wrap(h)
	_, err = io.Copy(w, f)
	if lf, ok := w.(*lfWriter); ok && err == nil {
		err = lf.flush()
	}
	return h.Sum(), errors.Join(err, f.Close())
}

// crlfCounter counts the CRLF pairs of a stream, also across two writes.
type crlfCounter struct {
	n  int64
	cr bool
}

func (c *crlfCounter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.cr && p[0] == '\n' {
		c.n++
	}
	c.n += int64(bytes.Count(p, []byte("\r\n")))
	c.cr = p[len(p)-1] == '\r'
	return len(p), nil
}

// lfWriter writes a stream with each CRLF pair as LF. It keeps a CR at the
// end of a write until the next write shows the byte after it.
type lfWriter struct {
	w  io.Writer
	cr bool
}

func (l *lfWriter) Write(p []byte) (int, error) {
	n := len(p)
	if n == 0 {
		return 0, nil
	}
	if l.cr && p[0] != '\n' {
		if _, err := l.w.Write([]byte{'\r'}); err != nil {
			return 0, err
		}
	}
	l.cr = p[n-1] == '\r'
	if l.cr {
		p = p[:n-1]
	}
	_, err := l.w.Write(bytes.ReplaceAll(p, []byte("\r\n"), []byte("\n")))
	return n, err
}

func (l *lfWriter) flush() error {
	if !l.cr {
		return nil
	}
	l.cr = false
	_, err := l.w.Write([]byte{'\r'})
	return err
}
