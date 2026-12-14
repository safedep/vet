package aitool

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"

	"github.com/safedep/dry/log"

	"github.com/safedep/vet/v2/internal/endpoint/inventory"
	"github.com/safedep/vet/v2/model"
)

const vsixExtensionsFile = "extensions.json"

// editors are the editors whose extensions vet lists, keyed by name. Path
// is the extensions directory relative to the home directory.
var editors = map[string]editorInfo{
	"code":        {Path: ".vscode/extensions", Ecosystem: model.EcosystemVSCode, DisplayName: "VS Code"},
	"vscodium":    {Path: ".vscode-oss/extensions", Ecosystem: model.EcosystemOpenVSX, DisplayName: "VSCodium"},
	"cursor":      {Path: ".cursor/extensions", Ecosystem: model.EcosystemOpenVSX, DisplayName: "Cursor"},
	"windsurf":    {Path: ".windsurf/extensions", Ecosystem: model.EcosystemOpenVSX, DisplayName: "Windsurf"},
	"antigravity": {Path: ".antigravity/extensions", Ecosystem: model.EcosystemOpenVSX, DisplayName: "Antigravity"},

	// On WSL, over Remote SSH and in a dev container, the remote server of
	// the editor installs the extensions here, not in the desktop folder.
	// Without these entries vet finds no extension on such a machine.
	"code-server":   {Path: ".vscode-server/extensions", Ecosystem: model.EcosystemVSCode, DisplayName: "VS Code"},
	"cursor-server": {Path: ".cursor-server/extensions", Ecosystem: model.EcosystemOpenVSX, DisplayName: "Cursor"},
}

type editorInfo struct {
	Path        string
	Ecosystem   model.Ecosystem
	DisplayName string
}

// vsixManifest is the extensions.json of one editor.
type vsixManifest struct {
	Path       string
	Ecosystem  model.Ecosystem
	Extensions []vsixExtension
}

type vsixExtension struct {
	ID      string
	Version string
}

// vsixManifestReader lists the extension manifests of the installed
// editors.
type vsixManifestReader interface {
	Manifests() ([]vsixManifest, error)
}

// vsixDir is an extensions directory and the ecosystem of its extensions.
type vsixDir struct {
	dir string
	eco model.Ecosystem
}

// vsixDirs reads the extensions.json of each extensions directory through
// files.
type vsixDirs struct {
	dirs  []vsixDir
	files inventory.Files
}

func (v *vsixDirs) add(dir string, eco model.Ecosystem) {
	v.dirs = append(v.dirs, vsixDir{dir: dir, eco: eco})
}

// newVSIXReader reads the extensions of each known editor under home,
// through files.
func newVSIXReader(files inventory.Files, home string) vsixDirs {
	names := make([]string, 0, len(editors))
	for n := range editors {
		names = append(names, n)
	}
	sort.Strings(names)
	out := vsixDirs{files: files}
	for _, n := range names {
		e := editors[n]
		out.add(filepath.Join(home, filepath.FromSlash(e.Path)), e.Ecosystem)
	}
	return out
}

// newVSIXReaderFromDirs reads the extensions of the given extensions
// directories. A directory must end in a known editor path.
func newVSIXReaderFromDirs(dirs []string) (vsixDirs, error) {
	var out vsixDirs
	for _, d := range dirs {
		eco, ok := ecosystemOfDir(d)
		if !ok {
			return vsixDirs{}, fmt.Errorf("unsupported editor path: %s", d)
		}
		out.add(d, eco)
	}
	return out, nil
}

func (v vsixDirs) Manifests() ([]vsixManifest, error) {
	var out []vsixManifest
	for _, d := range v.dirs {
		path := filepath.Join(d.dir, vsixExtensionsFile)
		b, err := v.files.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			log.Warnf("endpoint: read %s: %v", path, err)
			continue
		}
		var list []struct {
			Identifier struct {
				ID string `json:"id"`
			} `json:"identifier"`
			Version string `json:"version"`
		}
		if err := json.Unmarshal(b, &list); err != nil {
			log.Warnf("endpoint: decode %s: %v", path, err)
			continue
		}
		m := vsixManifest{Path: path, Ecosystem: d.eco}
		for _, e := range list {
			m.Extensions = append(m.Extensions, vsixExtension{ID: e.Identifier.ID, Version: e.Version})
		}
		out = append(out, m)
	}
	return out, nil
}

// ecosystemOfDir compares the last two path parts, such as ".vscode" and
// "extensions", so the OS path separator does not matter.
func ecosystemOfDir(dir string) (model.Ecosystem, bool) {
	base, editor := filepath.Base(dir), filepath.Base(filepath.Dir(dir))
	for _, e := range editors {
		p := filepath.FromSlash(e.Path)
		if base == filepath.Base(p) && editor == filepath.Base(filepath.Dir(p)) {
			return e.Ecosystem, true
		}
	}
	return "", false
}

// editorDisplayName returns the name of the editor of an extensions parent
// directory, for example "VS Code" for ".vscode".
func editorDisplayName(editorDir string) string {
	for _, e := range editors {
		if filepath.Base(filepath.Dir(filepath.FromSlash(e.Path))) == editorDir {
			return e.DisplayName
		}
	}
	return ""
}
