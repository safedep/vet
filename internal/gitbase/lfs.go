package gitbase

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing/object"
)

// LFSVersion is the first line of a Git LFS pointer, the text file that
// Git LFS commits in place of a large file. A checkout with no Git LFS has
// the pointer, not the large file.
const LFSVersion = "version https://git-lfs.github.com/spec/v1"

// maxLFSPointer is the size limit of a Git LFS pointer in the spec.
const maxLFSPointer = 1024

// LFSPointer is the object that a Git LFS pointer names. Git keeps the
// pointer in the tree, and a checkout with Git LFS holds the object in the
// working tree.
type LFSPointer struct {
	// OID is the SHA-256 of the object, in lower-case hex.
	OID  string `json:"oid"`
	Size int64  `json:"size"`
}

// ParseLFSPointer parses a Git LFS pointer: the version line, then the
// lines "oid sha256:<hex>" and "size <n>". It is false for any other
// content, and for a pointer with an extension, whose object vet cannot
// compare.
func ParseLFSPointer(data []byte) (LFSPointer, bool) {
	text, ok := strings.CutSuffix(string(data), "\n")
	if !ok || len(data) > maxLFSPointer {
		return LFSPointer{}, false
	}
	lines := strings.Split(text, "\n")
	if len(lines) != 3 || lines[0] != LFSVersion {
		return LFSPointer{}, false
	}
	oid, ok := strings.CutPrefix(lines[1], "oid sha256:")
	if _, err := hex.DecodeString(oid); !ok || err != nil || len(oid) != 2*sha256.Size || strings.ToLower(oid) != oid {
		return LFSPointer{}, false
	}
	size, ok := strings.CutPrefix(lines[2], "size ")
	n, err := strconv.ParseInt(size, 10, 64)
	if !ok || err != nil || n < 0 || strconv.FormatInt(n, 10) != size {
		return LFSPointer{}, false
	}
	return LFSPointer{OID: oid, Size: n}, true
}

// LFSPointerOf returns the Git LFS pointer that a base file holds. It reads
// only a file that is small enough to be a pointer.
func LFSPointerOf(f *object.File) (LFSPointer, bool, error) {
	if f.Size > maxLFSPointer || !f.Mode.IsFile() {
		return LFSPointer{}, false, nil
	}
	rd, err := f.Reader()
	if err != nil {
		return LFSPointer{}, false, err
	}
	data, err := io.ReadAll(io.LimitReader(rd, maxLFSPointer+1))
	if err := errors.Join(err, rd.Close()); err != nil {
		return LFSPointer{}, false, err
	}
	if !bytes.HasPrefix(data, []byte(LFSVersion)) {
		return LFSPointer{}, false, nil
	}
	p, ok := ParseLFSPointer(data)
	return p, ok, nil
}

// Matches reports whether a head file is the object that the pointer
// names. It compares the size first, and hashes the file as a stream only
// when the size matches.
func (p LFSPointer) Matches(fsys fs.FS, rel string) (bool, error) {
	f, err := fsys.Open(rel)
	if err != nil {
		return false, err
	}
	info, err := f.Stat()
	if err != nil || info.Size() != p.Size {
		return false, errors.Join(err, f.Close())
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	if err := errors.Join(err, f.Close()); err != nil {
		return false, err
	}
	return hex.EncodeToString(h.Sum(nil)) == p.OID, nil
}
