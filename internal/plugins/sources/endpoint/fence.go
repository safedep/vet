package endpoint

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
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
	lstat  func(name string) (fs.FileInfo, error)
	prefix string
	limit  int64
}

// folderFS returns a guarded file system of a folder on disk. It follows
// each link, as an audit of the current user does.
func folderFS(dir string) guardedFS {
	join := func(name string) string { return filepath.Join(dir, filepath.FromSlash(name)) }
	return guardedFS{
		open:  func(name string, flag int) (*os.File, error) { return os.OpenFile(join(name), flag, 0) },
		stat:  func(name string) (fs.FileInfo, error) { return os.Stat(join(name)) },
		lstat: func(name string) (fs.FileInfo, error) { return os.Lstat(join(name)) },
	}
}

// fencedFS returns a guarded file system of a folder of another user.
// os.Root keeps each open and each link inside the folder, so a link of
// the user cannot make root read a file of another user. A link inside the
// folder works.
func fencedFS(dir string) guardedFS {
	return rootedFS(dir, func() (*os.Root, error) { return os.OpenRoot(dir) })
}

// anchoredFS returns a guarded file system of the folder rel under the
// folder anchor, which only root can change. Each call opens anchor, and
// then each folder of rel in turn, so a user who can write to a folder of
// rel cannot move the fence with a link.
func anchoredFS(dir, anchor, rel string) guardedFS {
	return rootedFS(dir, func() (*os.Root, error) { return openUnder(anchor, rel) })
}

// errMoved is the error of a folder that is a link, or that a user swaps
// while vet opens it.
var errMoved = errors.New("the folder is a link or moved during the open")

// openUnder opens the folder rel under the folder anchor. It refuses a
// link in rel. A user can swap a folder of rel for a link between the
// check and the open, so openUnder also checks that the open folder is the
// folder that it checked.
func openUnder(anchor, rel string) (*os.Root, error) {
	r, err := os.OpenRoot(anchor)
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(filepath.ToSlash(rel), "/") {
		if part == "" || part == "." {
			continue
		}
		next, err := openPart(r, part)
		closeQuiet(r)
		if err != nil {
			return nil, err
		}
		r = next
	}
	return r, nil
}

// openPart opens the folder part of r, which must not be a link.
func openPart(r *os.Root, part string) (*os.Root, error) {
	want, err := r.Lstat(part)
	if err != nil {
		return nil, err
	}
	if !want.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: part, Err: errMoved}
	}
	next, err := r.OpenRoot(part)
	if err != nil {
		return nil, err
	}
	got, err := next.Stat(".")
	if err == nil && !os.SameFile(want, got) {
		err = &fs.PathError{Op: "open", Path: part, Err: errMoved}
	}
	if err != nil {
		closeQuiet(next)
		return nil, err
	}
	return next, nil
}

// rootedFS returns a guarded file system of the folder dir, which open
// opens as an os.Root. Each call opens the folder again, so the file
// system needs no close and works for the whole scan.
//
// os.Root refuses a link with an absolute target, also one that stays in
// the folder. For such a name, vet resolves the links, and opens the real
// path through os.Root again when it is in the folder. os.Root checks that
// open, so a link that changes between the two steps cannot leave the
// folder.
func rootedFS(dir string, open func() (*os.Root, error)) guardedFS {
	inside := func(name string) (string, bool) {
		target, err := filepath.EvalSymlinks(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			return "", false
		}
		return relUnder(realPath(dir), target)
	}
	withRoot := func(fn func(r *os.Root, name string) error, name string) error {
		r, err := open()
		if err != nil {
			return err
		}
		defer closeQuiet(r)
		err = fn(r, name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			if rel, ok := inside(name); ok {
				return fn(r, rel)
			}
		}
		return err
	}
	return guardedFS{
		open: func(name string, flag int) (f *os.File, err error) {
			err = withRoot(func(r *os.Root, n string) (err error) {
				f, err = r.OpenFile(n, flag, 0)
				return err
			}, name)
			return f, err
		},
		stat: func(name string) (info fs.FileInfo, err error) {
			err = withRoot(func(r *os.Root, n string) (err error) {
				info, err = r.Stat(n)
				return err
			}, name)
			return info, err
		},
		// lstat resolves the folder of the name only, so a link at the name
		// itself stays a link.
		lstat: func(name string) (info fs.FileInfo, err error) {
			dir, base := path.Split(name)
			err = withRoot(func(r *os.Root, n string) (err error) {
				info, err = r.Lstat(path.Join(filepath.ToSlash(n), base))
				return err
			}, path.Clean(dir))
			return info, err
		},
	}
}

func closeQuiet(c io.Closer) {
	if err := c.Close(); err != nil {
		log.Debugf("endpoint: close: %v", err)
	}
}

// fence is a folder that vet keeps each read in, and the file system that
// reads it. The zero fence is no fence.
type fence struct {
	dir string
	fs  guardedFS
}

// homeFence returns the fence of the home directory of another user.
func homeFence(home string) fence { return fence{dir: home, fs: fencedFS(home)} }

func (f fence) none() bool { return f.dir == "" }

// holds reports a regular file at the path p, read through the fence.
func (f fence) holds(p string) bool {
	rel, ok := relUnder(f.dir, p)
	if !ok {
		return false
	}
	info, err := f.fs.Stat(filepath.ToSlash(rel))
	return err == nil && info.Mode().IsRegular()
}

// rootFS returns the guarded file system of a folder of installed
// packages, the folder on disk that its names start from, and the name of
// the folder in it. A fenced folder is read through its fence.
func rootFS(r packageRoot) (g guardedFS, base, dir string, err error) {
	base, target := fsRoot(r.path), r.path
	g = folderFS(base)
	if !r.fence.none() {
		g, base, target = r.fence.fs, r.fence.dir, realPath(r.path)
	}
	rel, ok := relUnder(realPathIf(!r.fence.none(), base), target)
	if !ok {
		return guardedFS{}, "", "", fmt.Errorf("%s is outside %s", r.path, base)
	}
	return g, base, filepath.ToSlash(rel), nil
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
		err = &fs.PathError{Op: "open", Path: name, Err: tooLarge(g.limit)}
	case g.limit > 0:
		return &limitedFile{f: f, name: name, limit: g.limit}, nil
	default:
		return f, nil
	}
	closeQuiet(f)
	return nil, err
}

var errNegativeOffset = errors.New("negative offset")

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

// Lstat returns the file info of a name, and does not follow a link at the
// name itself.
func (g guardedFS) Lstat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrInvalid}
	}
	return g.lstat(g.name(name))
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

// tooLarge is the error of a file over a cap.
func tooLarge(limit int64) error { return fmt.Errorf("the file has more than %d bytes", limit) }

// limitedFile is a regular file that gives at most limit bytes. A file can
// grow after the check of its size, so a read past the cap returns an
// error, never part of the file with no error. It keeps the io.ReaderAt and
// io.Seeker of the file, which the extractors use.
type limitedFile struct {
	f     *os.File
	name  string
	limit int64
	off   int64
}

func (l *limitedFile) Stat() (fs.FileInfo, error) { return l.f.Stat() }
func (l *limitedFile) Close() error               { return l.f.Close() }

func (l *limitedFile) grew() error {
	return &fs.PathError{Op: "read", Path: l.name, Err: tooLarge(l.limit)}
}

// past returns the error of a read that starts past the cap: io.EOF for a
// file that still fits the cap, else the error of a file that grew.
func (l *limitedFile) past() error {
	info, err := l.f.Stat()
	if err != nil {
		return err
	}
	if info.Size() <= l.limit {
		return io.EOF
	}
	return l.grew()
}

// Read reads up to one byte past the cap, to find a file that grew.
func (l *limitedFile) Read(p []byte) (int, error) {
	if l.off > l.limit {
		return 0, l.past()
	}
	if room := l.limit + 1 - l.off; int64(len(p)) > room {
		p = p[:room]
	}
	n, err := l.f.Read(p)
	l.off += int64(n)
	if l.off > l.limit {
		return n - int(l.off-l.limit), l.grew()
	}
	return n, err
}

// ReadAt reads up to one byte past the cap, to find a file that grew.
func (l *limitedFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, &fs.PathError{Op: "readat", Path: l.name, Err: errNegativeOffset}
	}
	if off > l.limit {
		return 0, l.past()
	}
	q := p
	if room := l.limit + 1 - off; int64(len(q)) > room {
		q = q[:room]
	}
	n, err := l.f.ReadAt(q, off)
	if off+int64(n) > l.limit {
		return int(l.limit - off), l.grew()
	}
	if n < len(p) && err == nil {
		err = io.EOF
	}
	return n, err
}

func (l *limitedFile) Seek(offset int64, whence int) (int64, error) {
	pos, err := l.f.Seek(offset, whence)
	if err == nil {
		l.off = pos
	}
	return pos, err
}

// endpointFS is the file system of an endpoint artifact, with names from
// the root of the volume. A file under the home of another user, or under
// a machine-wide npm folder with --all-users, goes through the fence of
// that folder. The engine and the controls read each file of the audit
// through it, so a file that a user swaps for a link after the source
// found it gives nothing out of the fence. A file of the user that runs vet
// follows each link, as before.
type endpointFS struct {
	plain  guardedFS
	fences []fenceDir
}

// fenceDir routes the names under prefix, from the volume root, to fs, a
// file system in the fence folder.
type fenceDir struct {
	prefix string
	fs     guardedFS
	folder fence
}

// addFence adds the fence f for the names of its folder, unless the folder
// has a fence or is not under root.
func (e *endpointFS) addFence(root string, f fence) {
	if f.none() {
		return
	}
	rel, ok := relUnder(root, f.dir)
	if !ok {
		return
	}
	prefix := filepath.ToSlash(rel)
	for _, d := range e.fences {
		if d.prefix == prefix {
			return
		}
	}
	e.fences = append(e.fences, fenceDir{prefix: prefix, fs: f.fs, folder: f})
}

// match returns the fence with the longest prefix of name, and the name in
// that fence.
func (e endpointFS) match(name string) (fenceDir, string, bool) {
	var best fenceDir
	rest, found := name, false
	for _, f := range e.fences {
		if found && len(f.prefix) <= len(best.prefix) {
			continue
		}
		if r, ok := cutName(name, f.prefix); ok {
			best, rest, found = f, r, true
		}
	}
	return best, rest, found
}

// pick returns the fence with the longest prefix of name, or the plain
// file system.
func (e endpointFS) pick(name string) (guardedFS, string) {
	if f, rest, ok := e.match(name); ok {
		return f.fs, rest
	}
	return e.plain, name
}

// reaches reports whether a read of p, a path under root, can reach real,
// the path on disk that p links to. A path in a fence reaches only the
// folder of the fence. A path with no fence reaches each path.
func (e endpointFS) reaches(root, p, real string) bool {
	rel, ok := relUnder(root, p)
	if !ok {
		return false
	}
	f, _, ok := e.match(filepath.ToSlash(rel))
	if !ok {
		return true
	}
	_, ok = relUnder(realPath(f.folder.dir), real)
	return ok
}

// foldCase matches the names of the artifact with no regard to case, as
// filepath.Rel and the file system of Windows do. It is a variable for the
// tests.
var foldCase = runtime.GOOS == "windows"

// sameName reports two names that are equal under the rule of foldCase.
func sameName(a, b string) bool {
	if foldCase {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// cutName returns the name under prefix, or "." for prefix itself, when
// each folder of prefix matches name under the rule of foldCase. pick and
// bind both use it, so that a name that bind finds under a fence goes
// through that fence.
func cutName(name, prefix string) (string, bool) {
	rest, more := name, true
	for part := range strings.SplitSeq(prefix, "/") {
		if !more {
			return "", false
		}
		var head string
		head, rest, more = strings.Cut(rest, "/")
		if !sameName(head, part) {
			return "", false
		}
	}
	if !more {
		return ".", true
	}
	return rest, true
}

// bind fences the folder real, that the audit reads under the name dir,
// when real is in a fenced folder, such as the home of another user, and
// dir is not. A --projects folder or a linked folder can be such a name.
// Without the bind, the engine reads the files under dir through the plain
// file system, and a link of the user could make root read a file out of
// the fence.
func (e *endpointFS) bind(root, dir, real string) error {
	name, inRoot := relUnder(root, dir)
	name = filepath.ToSlash(name)
	for _, f := range e.fences {
		if _, ok := cutName(name, f.prefix); ok && inRoot {
			return nil
		}
	}
	for _, f := range e.fences {
		rel, ok := relUnder(realPath(f.folder.dir), real)
		if !ok {
			continue
		}
		if !inRoot {
			return fmt.Errorf("endpoint: %s is outside %s", dir, root)
		}
		e.fences = append(e.fences, fenceDir{prefix: name, fs: f.folder.fs.sub(filepath.ToSlash(rel)), folder: f.folder})
		return nil
	}
	return nil
}

// relUnder returns the path of p from base, when p is base or is under it.
func relUnder(base, p string) (string, bool) {
	rel, err := filepath.Rel(base, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return rel, true
}

// Open opens a file. It caps a package.json at maxConfigFile at the open,
// as the reader of the global npm folders does, so a file that grows after
// the source found it gets the cap too.
func (e endpointFS) Open(name string) (fs.File, error) {
	g, rest := e.pick(name)
	if sameName(path.Base(name), "package.json") {
		g = g.withLimit(maxConfigFile)
	}
	return g.Open(rest)
}

func (e endpointFS) ReadDir(name string) ([]fs.DirEntry, error) {
	g, rest := e.pick(name)
	return g.ReadDir(rest)
}

func (e endpointFS) Stat(name string) (fs.FileInfo, error) {
	g, rest := e.pick(name)
	return g.Stat(rest)
}
