package endpoint

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/safedep/dry/log"

	"github.com/safedep/vet/v2/internal/plugins/extractors/scalibr"
	"github.com/safedep/vet/v2/model"
)

// globalPackages returns one manifest for each global package directory
// that exists. Each package is a direct npm package.
func globalPackages(ctx context.Context, roots []packageRoot) ([]*model.Manifest, error) {
	var out []*model.Manifest
	for _, r := range roots {
		pkgs, err := installedPackages(ctx, r)
		if err != nil {
			return nil, err
		}
		if len(pkgs) == 0 {
			continue
		}
		out = append(out, &model.Manifest{
			ID: model.ManifestID(r.path, string(npmGlobal)), Path: r.path, Ecosystem: model.EcosystemNpm,
			Kind: model.ManifestKindEndpoint, Extractor: string(npmGlobal), Packages: pkgs,
		})
	}
	return out, nil
}

// installedPackages reads the package.json of each package directly under
// a global npm folder.
func installedPackages(ctx context.Context, r packageRoot) ([]*model.Package, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g, _, dir, err := rootFS(r)
	if err != nil {
		log.Warnf("endpoint: %v", err)
		return nil, nil
	}
	g = g.sub(dir)
	entries, err := fs.ReadDir(g, ".")
	if err != nil {
		return nil, nil
	}
	var dirs []string
	for _, e := range entries {
		name := e.Name()
		switch {
		case strings.HasPrefix(name, "."):
		case strings.HasPrefix(name, "@"):
			scoped, err := fs.ReadDir(g, name)
			if err != nil {
				continue
			}
			for _, s := range scoped {
				dirs = append(dirs, path.Join(name, s.Name()))
			}
		default:
			dirs = append(dirs, name)
		}
	}
	sort.Strings(dirs)
	var out []*model.Package
	for _, d := range dirs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b, err := readFile(g, path.Join(d, "package.json"), maxConfigFile)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				log.Warnf("endpoint: %s: %v", filepath.Join(r.path, filepath.FromSlash(d)), err)
			}
			continue
		}
		var pj struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if err := json.Unmarshal(b, &pj); err != nil || pj.Name == "" || pj.Version == "" {
			log.Debugf("endpoint: skip %s: no name or version", d)
			continue
		}
		id, err := model.NewPackageVersion(model.EcosystemNpm, pj.Name, pj.Version)
		if err != nil {
			log.Debugf("endpoint: skip %s: %v", d, err)
			continue
		}
		out = append(out, &model.Package{ID: id, Direct: true})
	}
	return out, nil
}

// rootPackages reads a folder of installed packages with the installed
// extractors. It returns one manifest for the folder, or one for each
// binary of a folder of binaries, so that a finding names the binary. A
// file that an extractor cannot read does not stop the others. The
// extractors read through a guarded file system: it opens no FIFO and no
// device, and it keeps a folder of another user fenced.
func rootPackages(ctx context.Context, exs []filesystem.Extractor, r packageRoot) []*model.Manifest {
	kr := kindReaders[r.kind]
	g, base, dir, err := rootFS(r)
	if err != nil {
		log.Warnf("endpoint: %v", err)
		return nil
	}
	g = g.withLimit(kr.maxSize)
	folder := &model.Manifest{
		ID: model.ManifestID(r.path, string(r.kind)), Path: r.path, Kind: model.ManifestKindEndpoint,
		Extractor: string(r.kind), Ecosystem: kr.ecosystem,
	}
	var out []*model.Manifest
	for _, pattern := range kr.files {
		found, err := fs.Glob(g.sub(dir), pattern)
		if err != nil {
			log.Debugf("endpoint: list %s under %s: %v", pattern, r.path, err)
			continue
		}
		for _, name := range found {
			if ctx.Err() != nil {
				return nil
			}
			rel := path.Join(dir, name)
			info, err := g.Stat(rel)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			ms, errs := scalibr.Extract(ctx, scalibr.Input{FS: g, Root: base, Path: rel, Info: info}, scalibr.Wanted(exs, rel, info))
			for _, err := range errs {
				log.Warnf("endpoint: %s: %v", r.path, err)
			}
			if !kr.perFile {
				for _, m := range ms {
					addPackages(folder, m.Packages)
				}
				continue
			}
			f := filepath.Join(r.path, filepath.FromSlash(name))
			bin := &model.Manifest{
				ID: model.ManifestID(f, string(r.kind)), Path: f, Kind: model.ManifestKindEndpoint, Extractor: string(r.kind),
			}
			for _, m := range ms {
				bin.Ecosystem = cmp.Or(bin.Ecosystem, m.Ecosystem)
				addPackages(bin, m.Packages)
			}
			if len(bin.Packages) > 0 {
				out = append(out, sortPackages(bin))
			}
		}
	}
	if len(folder.Packages) > 0 {
		out = append(out, sortPackages(folder))
	}
	return out
}

// addPackages adds each package that the manifest does not hold yet.
func addPackages(m *model.Manifest, pkgs []*model.Package) {
	for _, p := range pkgs {
		if !slices.ContainsFunc(m.Packages, func(q *model.Package) bool { return q.ID.Equal(p.ID) }) {
			m.Packages = append(m.Packages, p)
		}
	}
}

func sortPackages(m *model.Manifest) *model.Manifest {
	slices.SortStableFunc(m.Packages, func(a, b *model.Package) int { return strings.Compare(string(a.ID.Key()), string(b.ID.Key())) })
	return m
}
