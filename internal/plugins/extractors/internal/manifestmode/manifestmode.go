// Package manifestmode holds the rules that the manifest extractors share.
// A manifest extractor reads the declared dependencies of a project with
// no lockfile.
package manifestmode

import (
	"errors"
	"io/fs"
	"path"
)

// Locked reports whether one of the lockfiles is in dir or in a parent of
// dir. A workspace keeps one lockfile at its root for every member, so a
// member manifest is locked by the root lockfile. The search stops at the
// root of the Git repository that holds dir: a lockfile above it belongs to
// another project, such as a Cargo.lock in the home folder.
func Locked(fsys fs.FS, dir string, lockfiles []string) (bool, error) {
	for {
		for _, name := range lockfiles {
			found, err := exists(fsys, path.Join(dir, name))
			if found || err != nil {
				return found, err
			}
		}
		if dir == "." || dir == "/" || dir == "" {
			return false, nil
		}
		if repo, err := exists(fsys, path.Join(dir, ".git")); repo || err != nil {
			return false, err
		}
		dir = path.Dir(dir)
	}
}

func exists(fsys fs.FS, name string) (bool, error) {
	_, err := fs.Stat(fsys, name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
