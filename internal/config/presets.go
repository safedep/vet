package config

import (
	"fmt"
	"slices"
	"strings"
)

// Preset is a set of config keys that vet scan --preset applies as one
// layer, above the defaults and below the managed file, the config file,
// the environment and the flags.
type Preset struct {
	Name        string
	Description string
	// Keys maps a key to its raw value, as a flag gives it.
	Keys map[string]string
}

// presets is the one list of presets. The flag help, the usage error and
// the docs read it.
var presets = []Preset{
	{
		Name:        "cbom",
		Description: "A crypto inventory with the crypto profile nist-ir-8547, and no call to SafeDep and no GitHub check of action refs.",
		Keys: map[string]string{
			"plugins.insights.enabled":                 "false",
			"plugins.malysis.enabled":                  "false",
			"plugins.actionrefs.enabled":               "false",
			"plugins.codeusage.options.reach":          "off",
			"plugins.codeusage.options.symbols_update": "false",
			"plugins.crypto.options.profile":           "nist-ir-8547",
		},
	},
}

// Presets returns the presets in name order.
func Presets() []Preset { return slices.Clone(presets) }

// PresetNames returns the names of the presets, as "cbom".
func PresetNames() []string {
	out := make([]string, 0, len(presets))
	for _, p := range presets {
		out = append(out, p.Name)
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
	list := strings.Join(PresetNames(), ", ")
	return Preset{}, newError(CodePresetUnknown, fmt.Sprintf("unknown preset %q: the presets are %s", name, list),
		"Use --preset "+list)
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
