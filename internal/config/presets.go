package config

import (
	"fmt"
	"slices"
	"strings"

	"github.com/safedep/vet/v2/report"
)

// Preset is a set of config keys that --preset applies as one layer, above
// the defaults and below the managed file, the config file, the environment
// and the flags.
type Preset struct {
	Name        string
	Description string
	// Kinds are the scan kinds that take the preset: vet scan, vet
	// endpoint audit or both.
	Kinds []report.ScanKind
	// Keys maps a key to its raw value, as a flag gives it.
	Keys map[string]string
}

// presets is the one list of presets. The flag help, the usage error and
// the docs read it.
var presets = []Preset{
	{
		Name:        "cbom",
		Description: "A crypto inventory with the crypto profile nist-ir-8547, and no call to SafeDep and no GitHub check of action refs.",
		Kinds:       []report.ScanKind{report.ScanKindScan},
		Keys: map[string]string{
			"plugins.insights.enabled":                 "false",
			"plugins.malysis.enabled":                  "false",
			"plugins.actionrefs.enabled":               "false",
			"plugins.codeusage.options.reach":          "off",
			"plugins.codeusage.options.symbols_update": "false",
			"plugins.crypto.options.profile":           "nist-ir-8547",
		},
	},
	{
		Name:        "inventory",
		Description: "A package inventory of the machine: every package of the --projects folders, and no call to SafeDep for package data. The inventory sync stays on.",
		Kinds:       []report.ScanKind{report.ScanKindEndpoint},
		Keys: map[string]string{
			"endpoint.packages":        "all",
			"plugins.insights.enabled": "false",
			"plugins.malysis.enabled":  "false",
		},
	},
}

// Presets returns the presets.
func Presets() []Preset { return slices.Clone(presets) }

// PresetNames returns the names of the presets that a scan kind takes, as
// "cbom".
func PresetNames(kind report.ScanKind) []string {
	var out []string
	for _, p := range presets {
		if slices.Contains(p.Kinds, kind) {
			out = append(out, p.Name)
		}
	}
	return out
}

// PresetNamed returns the preset with a name, or a usage error that lists
// the presets.
func PresetNamed(name string) (Preset, error) {
	for _, p := range presets {
		if p.Name == name {
			return p, nil
		}
	}
	names := make([]string, 0, len(presets))
	for _, p := range presets {
		names = append(names, p.Name)
	}
	return Preset{}, unknownPreset(name, names)
}

// PresetFor returns the preset with a name that a scan kind takes. An
// unknown preset, or a preset of another kind, is a usage error that lists
// the presets of the kind.
func PresetFor(kind report.ScanKind, name string) (Preset, error) {
	names := PresetNames(kind)
	p, err := PresetNamed(name)
	switch {
	case err != nil:
		return Preset{}, unknownPreset(name, names)
	case !slices.Contains(p.Kinds, kind):
		list := strings.Join(names, ", ")
		return Preset{}, newError(CodePresetKind,
			fmt.Sprintf("the preset %s does not apply to %s: its presets are %s", name, command(kind), list),
			"Use --preset "+list)
	}
	return p, nil
}

func unknownPreset(name string, names []string) error {
	list := strings.Join(names, ", ")
	return newError(CodePresetUnknown, fmt.Sprintf("unknown preset %q: the presets are %s", name, list),
		"Use --preset "+list)
}

// command names the command of a scan kind.
func command(kind report.ScanKind) string {
	if kind == report.ScanKindEndpoint {
		return "vet endpoint audit"
	}
	return "vet scan"
}

// applyPreset sets the keys of a preset in the tree, with the preset as
// their origin.
func (l *Loaded) applyPreset(tree map[string]any, name string) error {
	p, err := PresetNamed(name)
	if err != nil {
		return err
	}
	origin := Origin{Layer: LayerPreset, Source: p.Name}
	keys := make([]string, 0, len(p.Keys))
	for k := range p.Keys {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if !l.plugins.knownKey(key) {
			return l.plugins.unknownKey(key)
		}
		if err := setKey(tree, key, p.Keys[key]); err != nil {
			return invalidValue(key, p.Keys[key], origin, err)
		}
		l.Origins.set(key, origin)
	}
	return nil
}
