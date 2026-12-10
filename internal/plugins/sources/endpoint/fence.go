package endpoint

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/safedep/dry/log"
)

// guardedFS is a read-only file system that opens only a folder, or a
// regular file of at most limit bytes. It opens a file with no block and
// checks the open file, so that a FIFO or a device in place of a file
// cannot stop or flood an audit. The extractors read the file that it
// checked. Each name is under prefix. It satisfies the Scalibr file system
// interface.
type guardedFS struct {
	open   func(name string, flag int) (*os.File, error)
	stat   func(name string) (fs.FileInfo, error)
	prefix string
	limit  int64
}

// folderFS returns a guarded file system of a folder on disk. It follows
// each link, as an audit of the current user does.
func folderFS(dir string) guardedFS {
	join := func(name string) string { return filepath.Join(dir, filepath.FromSlash(name)) }
	return guardedFS{
		open: func(name string, flag int) (*os.File, error) { return os.OpenFile(join(name), flag, 0) },
		stat: func(name string) (fs.FileInfo, error) { return os.Stat(join(name)) },
	}
}

// fencedFS returns a guarded file system of a folder of another user.
// os.Root keeps each open and each link inside the folder, so a link of
// the user cannot make root read a file of another user. A link inside the
// folder works.
//
// os.Root refuses a link with an absolute target, also one that stays in
// the folder. For such a name, vet resolves the links, and opens the real
// path through os.Root again when it is in the folder. os.Root checks that
// open, so a link that changes between the two steps cannot leave the
// folder.
func fencedFS(dir string) (guardedFS, func(), error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return guardedFS{}, nil, err
	}
	real := realPath(dir)
	inside := func(name string) (string, bool) {
		target, err := filepath.EvalSymlinks(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			return "", false
		}
		rel, err := filepath.Rel(real, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return "", false
		}
		return rel, true
	}
	g := guardedFS{
		open: func(name string, flag int) (*os.File, error) {
			f, err := r.OpenFile(name, flag, 0)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				if rel, ok := inside(name); ok {
					return r.OpenFile(rel, flag, 0)
				}
			}
			return f, err
		},
		stat: func(name string) (fs.FileInfo, error) {
			info, err := r.Stat(name)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				if rel, ok := inside(name); ok {
					return r.Stat(rel)
				}
			}
			return info, err
		},
	}
	return g, func() { closeQuiet(r) }, nil
}

func closeQuiet(c io.Closer) {
	if err := c.Close(); err != nil {
		log.Debugf("endpoint: close: %v", err)
	}
}

// rootFS returns the guarded file system of a folder of installed
// packages, the folder on disk that its names start from, and the name of
// the folder in it. A folder of another user is fenced to the home
// directory of the user.
func rootFS(r packageRoot) (g guardedFS, base, dir string, done func(), err error) {
	base, target := fsRoot(r.path), r.path
	g, done = folderFS(base), func() {}
	if r.fence != "" {
		if g, done, err = fencedFS(r.fence); err != nil {
			return guardedFS{}, "", "", nil, err
		}
		base, target = r.fence, realPath(r.path)
	}
	rel, err := filepath.Rel(realPathIf(r.fence != "", base), target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		done()
		return guardedFS{}, "", "", nil, fmt.Errorf("%s is outside %s", r.path, base)
	}
	return g, base, filepath.ToSlash(rel), done, nil
}

// realPathIf returns the real path of p when real is true, else p.
func realPathIf(real bool, p string) string {
	if real {
		return realPath(p)
	}
	return p
}

// sub returns the file system of the folder dir, with "/".
func (g guardedFS) sub(dir string) guardedFS {
	g.prefix = g.name(dir)
	return g
}

// withLimit returns the file system with a size cap on each file.
func (g guardedFS) withLimit(limit int64) guardedFS {
	g.limit = limit
	return g
}

func (g guardedFS) name(name string) string {
	if g.prefix == "" {
		return name
	}
	return path.Join(g.prefix, name)
}

// Open opens a folder or a regular file.
func (g guardedFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	f, err := g.open(g.name(name), os.O_RDONLY|noBlock)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	switch {
	case err != nil:
	case info.IsDir():
		return f, nil
	case !info.Mode().IsRegular():
		err = &fs.PathError{Op: "open", Path: name, Err: errNotRegular}
	case g.limit > 0 && info.Size() > g.limit:
		err = &fs.PathError{Op: "open", Path: name, Err: fmt.Errorf("the file has more than %d bytes", g.limit)}
	default:
		return f, nil
	}
	closeQuiet(f)
	return nil, err
}

// errNotRegular is the error of a file that is not a regular file, such as
// a FIFO or a device.
var errNotRegular = errors.New("not a regular file")

// ReadDir lists a folder, sorted by name.
func (g guardedFS) ReadDir(name string) ([]fs.DirEntry, error) {
	f, err := g.Open(name)
	if err != nil {
		return nil, err
	}
	defer closeQuiet(f)
	d, ok := f.(fs.ReadDirFile)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errors.New("not a folder")}
	}
	entries, err := d.ReadDir(-1)
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, err
}

// Stat returns the file info of a name, through the links that the file
// system allows.
func (g guardedFS) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	return g.stat(g.name(name))
}

// readFile reads a regular file of at most limit bytes.
func readFile(g guardedFS, name string, limit int64) ([]byte, error) {
	f, err := g.withLimit(limit).Open(name)
	if err != nil {
		return nil, err
	}
	defer closeQuiet(f)
	if info, err := f.Stat(); err != nil || info.IsDir() {
		return nil, &fs.PathError{Op: "read", Path: name, Err: errNotRegular}
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s has more than %d bytes", name, limit)
	}
	return data, nil
}
