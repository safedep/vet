package endpoint

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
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
func globalPackages(roots []string) []*model.Manifest {
	var out []*model.Manifest
	for _, root := range roots {
		pkgs := installedPackages(root)
		if len(pkgs) == 0 {
			continue
		}
		out = append(out, &model.Manifest{
			ID: model.ManifestID(root, string(npmGlobal)), Path: root, Ecosystem: model.EcosystemNpm,
			Kind: model.ManifestKindEndpoint, Extractor: string(npmGlobal), Packages: pkgs,
		})
	}
	return out
}

func installedPackages(root string) []*model.Package {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var dirs []string
	for _, e := range entries {
		name := e.Name()
		switch {
		case strings.HasPrefix(name, "."):
		case strings.HasPrefix(name, "@"):
			scoped, err := os.ReadDir(filepath.Join(root, name))
			if err != nil {
				continue
			}
			for _, s := range scoped {
				dirs = append(dirs, filepath.Join(root, name, s.Name()))
			}
		default:
			dirs = append(dirs, filepath.Join(root, name))
		}
	}
	sort.Strings(dirs)
	var out []*model.Package
	for _, d := range dirs {
		b, err := readRegular(filepath.Join(d, "package.json"), maxConfigFile)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				log.Warnf("endpoint: %v", err)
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
	return out
}

// rootPackages reads a folder of installed packages with the installed
// extractors. It returns one manifest for the folder, or one for each
// binary of a folder of binaries, so that a finding names the binary. A
// file that an extractor cannot read does not stop the others.
func rootPackages(ctx context.Context, exs []filesystem.Extractor, r packageRoot) []*model.Manifest {
	kr := kindReaders[r.kind]
	vol := fsRoot(r.path)
	folder := &model.Manifest{
		ID: model.ManifestID(r.path, string(r.kind)), Path: r.path, Kind: model.ManifestKindEndpoint,
		Extractor: string(r.kind), Ecosystem: kr.ecosystem,
	}
	var out []*model.Manifest
	for _, g := range kr.files {
		found, err := fs.Glob(os.DirFS(r.path), g)
		if err != nil {
			log.Debugf("endpoint: list %s under %s: %v", g, r.path, err)
			continue
		}
		for _, name := range found {
			if ctx.Err() != nil {
				return nil
			}
			f := filepath.Join(r.path, filepath.FromSlash(name))
			info, err := os.Stat(f)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			rel, err := filepath.Rel(vol, f)
			if err != nil {
				continue
			}
			ms, errs := scalibr.ExtractFile(ctx, scalibr.File{Root: vol, Path: filepath.ToSlash(rel)}, exs)
			for _, err := range errs {
				log.Warnf("endpoint: %v", err)
			}
			if !kr.perFile {
				for _, m := range ms {
					addPackages(folder, m.Packages)
				}
				continue
			}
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
