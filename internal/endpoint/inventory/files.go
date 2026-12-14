package inventory

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Files reads the files of a scan by their path on disk. The zero value
// reads the disk and follows each link, as a scan of the user that runs vet
// does. FilesIn reads each file through a file system of one folder.
type Files struct {
	dir  string
	fsys fs.FS
}

// FilesIn returns the Files that read each path under dir through fsys,
// whose names are the paths from dir with "/". A path out of dir gives
// fs.ErrPermission. vet gives fsys the fence of the home of another user,
// so a link of the user cannot make root read a file out of the home.
func FilesIn(dir string, fsys fs.FS) Files {
	if fsys == nil {
		panic("inventory: FilesIn needs a file system")
	}
	return Files{dir: dir, fsys: fsys}
}

// name returns the name of the path p in fsys.
func (f Files) name(op, p string) (string, error) {
	rel, err := filepath.Rel(f.dir, p)
	if err != nil || !filepath.IsLocal(rel) {
		return "", &fs.PathError{Op: op, Path: p, Err: fs.ErrPermission}
	}
	return filepath.ToSlash(rel), nil
}

// ReadFile reads a file.
func (f Files) ReadFile(p string) ([]byte, error) {
	if f.fsys == nil {
		return os.ReadFile(p)
	}
	name, err := f.name("read", p)
	if err != nil {
		return nil, err
	}
	return fs.ReadFile(f.fsys, name)
}

// Open opens a file.
func (f Files) Open(p string) (fs.File, error) {
	if f.fsys == nil {
		return os.Open(p)
	}
	name, err := f.name("open", p)
	if err != nil {
		return nil, err
	}
	return f.fsys.Open(name)
}

// ReadDir lists a folder, sorted by name.
func (f Files) ReadDir(p string) ([]fs.DirEntry, error) {
	if f.fsys == nil {
		return os.ReadDir(p)
	}
	name, err := f.name("readdir", p)
	if err != nil {
		return nil, err
	}
	return fs.ReadDir(f.fsys, name)
}

// Stat returns the file info of a path, through its links.
func (f Files) Stat(p string) (fs.FileInfo, error) {
	if f.fsys == nil {
		return os.Stat(p)
	}
	name, err := f.name("stat", p)
	if err != nil {
		return nil, err
	}
	return fs.Stat(f.fsys, name)
}

// Glob returns the paths under dir that match pattern, a glob with "/".
// A glob character in dir is a plain character.
func (f Files) Glob(dir, pattern string) ([]string, error) {
	fsys, err := f.sub(dir)
	if err != nil {
		return nil, err
	}
	matches, err := fs.Glob(fsys, pattern)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, filepath.Join(dir, filepath.FromSlash(m)))
	}
	return out, nil
}

// WalkDir walks the folder root as filepath.WalkDir does, with the paths
// on disk. filepath.WalkDir does not follow a link at root. When fsys has
// an Lstat method, WalkDir does not follow it either, so the walk of a
// fenced home gives the same files as the walk of the home of the user
// that runs vet.
func (f Files) WalkDir(root string, fn fs.WalkDirFunc) error {
	if f.fsys == nil {
		return filepath.WalkDir(root, fn)
	}
	name, err := f.name("walk", root)
	if err != nil {
		return fn(root, nil, err)
	}
	if l, ok := f.fsys.(interface {
		Lstat(name string) (fs.FileInfo, error)
	}); ok {
		info, err := l.Lstat(name)
		if err != nil {
			return fn(root, nil, err)
		}
		if !info.IsDir() {
			err := fn(root, fs.FileInfoToDirEntry(info), nil)
			if errors.Is(err, fs.SkipDir) || errors.Is(err, fs.SkipAll) {
				return nil
			}
			return err
		}
	}
	return fs.WalkDir(f.fsys, name, func(p string, d fs.DirEntry, err error) error {
		return fn(filepath.Join(f.dir, filepath.FromSlash(p)), d, err)
	})
}

func (f Files) sub(dir string) (fs.FS, error) {
	if f.fsys == nil {
		return os.DirFS(dir), nil
	}
	name, err := f.name("sub", dir)
	if err != nil {
		return nil, err
	}
	return fs.Sub(f.fsys, name)
}
