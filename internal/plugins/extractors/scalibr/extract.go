package scalibr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"

	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"

	"github.com/safedep/vet/v2/model"
)

// ErrNoManifest is the error of an extractor of a file-only kind for a
// file that needs no manifest, such as a build config with no sign of
// hidden code. Extract skips the file with no error, so a clean file adds
// nothing to the report.
var ErrNoManifest = errors.New("scalibr: the file needs no manifest")

// Skipped is the error of an extractor for a file that it skips while the
// report must say so, such as a Git LFS pointer in place of a model. The
// file gives no manifest. The engine reports each skip as a warning with
// the code and the message. Keep the path out of the message, so that the
// engine counts the skips of many files in one diagnostic.
type Skipped struct {
	Code    string
	Message string
}

func (s *Skipped) Error() string { return s.Message }

// File is one file of a target.
type File struct {
	// Root is the target on disk.
	Root string
	// Path is relative to Root, with "/".
	Path string
}

// ExtractFile runs each extractor that wants a file on disk, and converts
// each result to a manifest. An extractor error does not stop the others.
// The errors come back with the manifests.
//
// The file system of Scalibr holds a handle on Root until it closes, and
// Windows refuses to remove a folder that a handle holds. ExtractFile
// closes it before it returns, so the caller can remove Root at once, as
// the delta does with its folder of base files. The file system opens
// Root again if a manifest reads a file through it later.
func ExtractFile(ctx context.Context, f File, exs []filesystem.Extractor) (ms []*model.Manifest, errs []error) {
	fsys := scalibrfs.DirFS(f.Root)
	defer func() {
		if c, ok := fsys.(io.Closer); ok {
			if err := c.Close(); err != nil {
				errs = append(errs, fmt.Errorf("close %s: %w", f.Root, err))
			}
		}
	}()
	info, err := fs.Stat(fsys, f.Path)
	if err != nil {
		return nil, []error{err}
	}
	return Extract(ctx, Input{FS: fsys, Root: f.Root, Path: f.Path, Info: info}, Wanted(exs, f.Path, info))
}

// Input is one file of a file system, for Extract.
type Input struct {
	// FS is a Scalibr file system, from FileSystem.
	FS fs.FS
	// Root is the root on disk, or empty for an image.
	Root string
	Path string
	Info fs.FileInfo
}

// Wanted returns the extractors that want a file.
func Wanted(exs []filesystem.Extractor, path string, info fs.FileInfo) []filesystem.Extractor {
	api := simplefileapi.New(path, info)
	var out []filesystem.Extractor
	for _, e := range exs {
		if e.FileRequired(api) {
			out = append(out, e)
		}
	}
	return out
}

// Extract runs the extractors on a file, with no FileRequired check, and
// converts each result to a manifest.
func Extract(ctx context.Context, in Input, exs []filesystem.Extractor) ([]*model.Manifest, []error) {
	f := File{Root: in.Root, Path: in.Path}
	fsys, ok := in.FS.(scalibrfs.FS)
	if !ok {
		return nil, []error{errors.New("scalibr: the input is not a Scalibr file system")}
	}
	info := in.Info
	var out []*model.Manifest
	var errs []error
	for _, e := range exs {
		inv, err := extractOne(ctx, e, fsys, f, info)
		if errors.Is(err, ErrNoManifest) {
			continue
		}
		var skip *Skipped
		if errors.As(err, &skip) {
			errs = append(errs, skip)
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %s: %w", e.Name(), f.Path, err))
			if len(inv.Packages) == 0 {
				continue
			}
		}
		m, perrs := ToManifest(Converted{Path: path.Clean(f.Path), Extractor: e.Name(), Root: fsys, Inventory: inv})
		errs = append(errs, perrs...)
		if m != nil {
			out = append(out, m)
		}
	}
	return out, errs
}

func extractOne(ctx context.Context, e filesystem.Extractor, fsys scalibrfs.FS, f File, info fs.FileInfo) (inv inventory.Inventory, err error) {
	r, err := fsys.Open(f.Path)
	if err != nil {
		return inv, err
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	return e.Extract(ctx, &filesystem.ScanInput{FS: fsys, Path: f.Path, Root: f.Root, Info: info, Reader: r})
}

// FileSystem returns the Scalibr file system of an artifact: the directory
// on disk at path, or root when it is already a Scalibr file system, as an
// image is. The caller calls release when it is done with the file system.
// For a directory it closes the handle that Scalibr holds on it, so the
// artifact can remove the directory, as a clone of a git URL does.
func FileSystem(path string, root fs.FS) (fsys scalibrfs.FS, release func() error, err error) {
	if path != "" {
		dir := scalibrfs.DirFS(path)
		release = func() error { return nil }
		if c, ok := dir.(io.Closer); ok {
			release = c.Close
		}
		return dir, release, nil
	}
	if fsys, ok := root.(scalibrfs.FS); ok {
		return fsys, func() error { return nil }, nil
	}
	return nil, nil, errors.New("scalibr: the artifact has no file system")
}
