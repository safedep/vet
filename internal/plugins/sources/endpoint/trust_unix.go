//go:build !windows

package endpoint

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// maxLinks caps the links that resolve follows in one path.
const maxLinks = 40

// rootOnly reports whether only root can change what the path p names:
// each folder that p and its links pass through belongs to root and has no
// group or world write bit. A link is as safe as the folder that holds it.
func rootOnly(p string) bool {
	_, ok := resolve(p, func(_ string, info fs.FileInfo) bool { return ownedByRoot(info) })
	return ok
}

// resolve walks the path p one part at a time, in order, as the kernel
// does, and returns the real path. It follows a link before it reads the
// next part, and it takes ".." to the parent of the folder that it has
// reached, not to the parent in the text of the path. trusted checks each
// folder that the walk passes, so it also checks the folder that holds
// each link. resolve fails when trusted refuses a folder, when a part does
// not exist, or after maxLinks links.
func resolve(p string, trusted func(dir string, info fs.FileInfo) bool) (string, bool) {
	sep := string(filepath.Separator)
	if !filepath.IsAbs(p) {
		return "", false
	}
	cur := sep
	if info, err := os.Lstat(cur); err != nil || !trusted(cur, info) {
		return "", false
	}
	parts := strings.Split(p, sep)
	for links := 0; len(parts) > 0; {
		part := parts[0]
		parts = parts[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			// cur holds no link, so its parent in the text is its real
			// parent, and the walk checked it on the way down.
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		info, err := os.Lstat(next)
		if err != nil {
			return "", false
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			links++
			target, err := os.Readlink(next)
			if err != nil || links > maxLinks {
				return "", false
			}
			if filepath.IsAbs(target) {
				cur = sep
			}
			parts = append(strings.Split(target, sep), parts...)
			continue
		}
		if !trusted(next, info) {
			return "", false
		}
		cur = next
	}
	return cur, true
}

// ownedByRoot reports a file of root with no group or world write bit.
func ownedByRoot(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0o022 == 0
}
