package codeusage

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/safedep/vet/v2/internal/gitbase"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

// maxOccurrences bounds the calls that a capability lists.
const maxOccurrences = 20

// maxBaseFile is the size above which a changed base file is not source
// code worth an analysis, such as a bundle or a data file. An unchanged
// file of any size keeps the matches of the head.
const maxBaseFile = 4 << 20

// Capabilities returns one capability for each signature that matches the
// code of the target, in id order. In pull request mode each capability
// gets its change against the base commit, and a capability of the base
// that the head does not have is removed. pkgs are all the packages of the
// scan, which give the library of each crypto asset.
func (e *Enricher) Capabilities(ctx context.Context, pkgs []*model.Package) ([]report.Capability, error) {
	if e.dir == "" {
		return nil, nil
	}
	if err := e.load(ctx); err != nil {
		return nil, err
	}
	e.usePackages(pkgs)
	blocks, err := signatureBlocks()
	if err != nil {
		return nil, err
	}
	profile := e.o.Crypto != nil
	head := group(visibleMatches(markRoots(e.matches, blocks), profile), blocks)
	e.setLibraries(head)
	judge(head, e.o.Crypto)
	if e.o.BaseRef == "" {
		return e.sortedCapabilities(head), nil
	}
	baseMatches, changedText, err := e.baseMatches(ctx)
	if err != nil {
		return nil, err
	}
	base := group(visibleMatches(markRoots(baseMatches, blocks), profile), blocks)
	headText := lineTexts(e.dir, e.matches)
	baseText := maps.Clone(headText)
	maps.Copy(baseText, changedText)
	markOccurrenceChanges(head, base, headText, baseText)
	for id, c := range head {
		c.Change = model.ChangeAdded
		if base[id] != nil {
			c.Change = model.ChangeUnchanged
		}
	}
	judge(base, e.o.Crypto)
	for id, c := range base {
		if head[id] == nil {
			c.Change = model.ChangeRemoved
			head[id] = c
		}
	}
	return e.sortedCapabilities(head), nil
}

// sortedCapabilities returns the capabilities in id order. With no crypto
// profile, no finding needs each call, so an asset keeps the calls of a
// report file and the number of all its calls. A target with many calls of
// one algorithm then gives a scan of the size of origin/v2.
func (e *Enricher) sortedCapabilities(m map[string]*report.Capability) []report.Capability {
	if e.o.Crypto == nil {
		for _, c := range m {
			for i := range c.CryptoAssets {
				a := &c.CryptoAssets[i]
				if len(a.Occurrences) > report.MaxReportOccurrences {
					a.OccurrenceCount = len(a.Occurrences)
					a.Occurrences = a.Occurrences[:report.MaxReportOccurrences]
				}
			}
		}
	}
	return sortedCapabilities(m)
}

// baseMatches returns the matches of the base commit, and the line text of
// the crypto calls of the changed files. A head file with the content of
// its base blob has the matches and the lines of the head, so only the
// base version of each changed file needs an analysis.
func (e *Enricher) baseMatches(ctx context.Context) (out []Match, text map[fileLine]string, err error) {
	tree, err := gitbase.Open(e.dir, e.o.BaseRef)
	if err != nil {
		return nil, nil, err
	}
	tmp, err := os.MkdirTemp("", "vet-code-base-")
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()

	unchanged := map[string]bool{}
	changed := 0
	fsys := os.DirFS(e.dir)
	err = tree.Walk(ctx, func(rel string, f *object.File) error {
		if skippedPath(rel) {
			return nil
		}
		if e.sameAsHead(fsys, rel, f) {
			unchanged[rel] = true
			return nil
		}
		if f.Size > maxBaseFile {
			return nil
		}
		changed++
		return gitbase.WriteBlob(f, filepath.Join(tmp, filepath.FromSlash(rel)))
	})
	if err != nil {
		return nil, nil, err
	}

	for _, m := range e.matches {
		if unchanged[m.FilePath] {
			out = append(out, m)
		}
	}
	if changed == 0 {
		return out, nil, nil
	}
	a, err := e.analyze(ctx, tmp)
	if err != nil {
		return nil, nil, err
	}
	ms := e.external(a.Matches)
	return append(out, ms...), lineTexts(tmp, ms), nil
}

// sameAsHead reports whether the head file has the content of the base
// blob. A CRLF checkout of an LF blob is larger than the blob, but at most
// twice its size. A file that vet cannot read is not the same.
func (e *Enricher) sameAsHead(fsys fs.FS, rel string, f *object.File) bool {
	info, err := os.Stat(filepath.Join(e.dir, filepath.FromSlash(rel)))
	if err != nil || info.Size() < f.Size || info.Size() > 2*f.Size {
		return false
	}
	same, err := gitbase.SameBlob(fsys, rel, f.Hash)
	return err == nil && same
}

// skippedPath reports a bundled script, or a path under a directory of
// installed or built code.
func skippedPath(rel string) bool {
	if bundledFile.MatchString(rel) {
		return true
	}
	for dir := path.Dir(rel); dir != "." && dir != "/"; dir = path.Dir(dir) {
		if skippedDir(dir) {
			return true
		}
	}
	return false
}

// group makes one capability of the matches of each signature, with each
// call once, in file and line order. The calls come before the literals,
// whose kind sorts after the empty kind, so the cap keeps the calls. A
// capability of a signature with a crypto block also gets its crypto
// assets, with every call and no cap.
func group(matches []Match, blocks cryptoBlocks) map[string]*report.Capability {
	type key struct {
		id string
		report.Occurrence
	}
	out := map[string]*report.Capability{}
	assets := map[string]cryptoAssets{}
	facts := callFacts(matches, blocks)
	// A file has many calls, and the test file globs are slow, so each
	// file is checked one time.
	type file struct{ path, language string }
	tests := map[file]bool{}
	isTest := func(path, language string) bool {
		t, ok := tests[file{path, language}]
		if !ok {
			t = cryptoTestFile(path, language)
			tests[file{path, language}] = t
		}
		return t
	}
	seen := map[key]bool{}
	for i, m := range matches {
		s := m.Signature
		c := out[s.ID]
		if c == nil {
			c = &report.Capability{
				ID: s.ID, Description: s.Description, Vendor: s.Vendor, Product: s.Product, Service: s.Service,
				Tags: slices.Clone(s.Tags), Occurrences: []report.Occurrence{},
			}
			out[s.ID] = c
		}
		o := report.Occurrence{File: m.FilePath, Line: m.Line, Column: m.Column, Language: m.Language, Callee: m.Callee, Kind: m.Kind}
		if seen[key{s.ID, o}] {
			continue
		}
		seen[key{s.ID, o}] = true
		c.Occurrences = append(c.Occurrences, o)
		f, ok := facts[i]
		if !ok {
			continue
		}
		if assets[s.ID] == nil {
			assets[s.ID] = cryptoAssets{}
		}
		assets[s.ID].add(m, f, o, isTest(o.File, o.Language))
	}
	for id, c := range out {
		c.CryptoAssets = assets[id].sorted()
		slices.SortFunc(c.Occurrences, func(a, b report.Occurrence) int {
			return cmp.Or(
				cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line),
				cmp.Compare(a.Column, b.Column), cmp.Compare(a.Callee, b.Callee),
			)
		})
		if len(c.Occurrences) > maxOccurrences {
			c.Occurrences = c.Occurrences[:maxOccurrences]
		}
	}
	return out
}

func sortedCapabilities(m map[string]*report.Capability) []report.Capability {
	out := make([]report.Capability, 0, len(m))
	for _, c := range m {
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b report.Capability) int { return cmp.Compare(a.ID, b.ID) })
	return out
}
