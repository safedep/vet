//go:build !windows

package endpoint

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// maxLinks caps the links that rootOnly follows in one path.
const maxLinks = 40

// rootOnly reports whether only root can change what the path p names:
// each folder that p and its links pass through belongs to root and has no
// group or world write bit. A link is as safe as the folder that holds it.
func rootOnly(p string) bool {
	return rootOnlyFrom(p, 0)
}

func rootOnlyFrom(p string, links int) bool {
	if links > maxLinks || !filepath.IsAbs(p) {
		return false
	}
	cur := string(filepath.Separator)
	if info, err := os.Lstat(cur); err != nil || !ownedByRoot(info) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(filepath.Clean(p), cur), cur)
	for i, part := range parts {
		if part == "" {
			continue
		}
		next := filepath.Join(cur, part)
		info, err := os.Lstat(next)
		if err != nil {
			return false
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(next)
			if err != nil {
				return false
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(cur, target)
			}
			return rootOnlyFrom(filepath.Join(append([]string{target}, parts[i+1:]...)...), links+1)
		}
		if !ownedByRoot(info) {
			return false
		}
		cur = next
	}
	return true
}

// ownedByRoot reports a file of root with no group or world write bit.
func ownedByRoot(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0o022 == 0
}
