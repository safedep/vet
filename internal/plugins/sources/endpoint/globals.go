package endpoint

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
		b, err := os.ReadFile(filepath.Join(d, "package.json"))
		if err != nil {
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
// extractors, and returns one manifest for the folder, or nil when it holds
// no package. A file that an extractor cannot read does not stop the others.
func rootPackages(ctx context.Context, exs []filesystem.Extractor, r packageRoot) *model.Manifest {
	vol := fsRoot(r.path)
	m := &model.Manifest{
		ID: model.ManifestID(r.path, string(r.kind)), Path: r.path, Kind: model.ManifestKindEndpoint, Extractor: string(r.kind),
	}
	seen := map[model.PackageKey]bool{}
	for _, g := range kindFiles[r.kind] {
		found, err := filepath.Glob(filepath.Join(r.path, filepath.FromSlash(g)))
		if err != nil {
			log.Debugf("endpoint: list %s: %v", g, err)
			continue
		}
		for _, f := range found {
			if ctx.Err() != nil {
				return nil
			}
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
			for _, fm := range ms {
				if m.Ecosystem == "" {
					m.Ecosystem = fm.Ecosystem
				}
				for _, p := range fm.Packages {
					if !seen[p.ID.Key()] {
						seen[p.ID.Key()] = true
						m.Packages = append(m.Packages, p)
					}
				}
			}
		}
	}
	if len(m.Packages) == 0 {
		return nil
	}
	sort.Slice(m.Packages, func(i, j int) bool { return m.Packages[i].ID.Key() < m.Packages[j].ID.Key() })
	return m
}
