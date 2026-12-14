package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/report"
)

// presetPlugins are the plugins that the cbom preset names.
var presetPlugins = []Plugin{
	{Name: "insights", Switch: true, On: true},
	{Name: "malysis", Switch: true, On: true},
	{Name: "actionrefs", Switch: true, On: true},
	{Name: "codeusage", Switch: true, On: true},
	{Name: "crypto", Switch: true, On: true},
}

const profileKey = "plugins.crypto.options.profile"

func TestPresetLayerSitsUnderTheFile(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, dir, "config.yml", "plugins:\n  crypto:\n    options:\n      profile: nsa-2026-12\n")
	cases := []struct {
		name   string
		opts   LoadOptions
		want   string
		origin Origin
	}{
		{"preset only", LoadOptions{}, "nist-ir-8547", Origin{Layer: LayerPreset, Source: "cbom"}},
		{"the file wins", LoadOptions{ConfigFile: file}, "nsa-2026-12", Origin{Layer: LayerFile, Source: file}},
		{
			"the env wins",
			LoadOptions{Environ: func() []string { return []string{"VET_PLUGINS_CRYPTO_OPTIONS_PROFILE=nsa-2026-12"} }},
			"nsa-2026-12",
			Origin{Layer: LayerEnv, Source: "VET_PLUGINS_CRYPTO_OPTIONS_PROFILE"},
		},
		{"the flag wins", LoadOptions{Flags: map[string]string{profileKey: "nsa-2026-12"}}, "nsa-2026-12", Origin{Layer: LayerFlag}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.opts
			o.Preset, o.LookupEnv, o.Plugins = "cbom", env(nil), presetPlugins
			l, err := Load(o)
			require.NoError(t, err)
			assert.Equal(t, tc.want, l.Config.PluginOptions("crypto")["profile"])
			assert.Equal(t, tc.origin, l.Origins.Of(profileKey))
			assert.Equal(t, false, l.Config.PluginOptions("codeusage")["symbols_update"], "the other keys of the preset stay")
		})
	}
}

func TestPresetOrigin(t *testing.T) {
	l, err := Load(LoadOptions{Preset: "cbom", LookupEnv: env(nil), Plugins: presetPlugins})
	require.NoError(t, err)
	o := l.Origins.Of("plugins.malysis.enabled")
	assert.Equal(t, Origin{Layer: LayerPreset, Source: "cbom"}, o)
	assert.Equal(t, "preset cbom", o.Short())
	assert.False(t, l.Config.PluginEnabled("malysis", true))
	assert.False(t, l.Config.PluginEnabled("insights", true))
	assert.False(t, l.Config.PluginEnabled("actionrefs", true))
	assert.Equal(t, "off", l.Config.PluginOptions("codeusage")["reach"])
}

func TestUnknownPresetIsAUsageError(t *testing.T) {
	_, err := Load(LoadOptions{Preset: "sbom", LookupEnv: env(nil), Plugins: presetPlugins})
	assert.Equal(t, CodePresetUnknown, errCode(t, err))
	assert.Contains(t, humanError(t, err), `unknown preset "sbom"`)
	assert.Contains(t, humanError(t, err), "cbom")
}

func TestPresetSetsTheProfileOnlyWhenNoLayerNamesOne(t *testing.T) {
	l, err := Load(LoadOptions{LookupEnv: env(nil), Plugins: presetPlugins})
	require.NoError(t, err)
	assert.Nil(t, l.Config.PluginOptions("crypto")["profile"], "with no preset no layer names a profile")
	assert.Equal(t, LayerDefault, l.Origins.Of(profileKey).Layer)
}

func TestPresetList(t *testing.T) {
	names := []string{}
	for _, p := range Presets() {
		names = append(names, p.Name)
		assert.NotEmpty(t, p.Description, p.Name)
		assert.NotEmpty(t, p.Keys, p.Name)
	}
	assert.Equal(t, []string{"cbom", "inventory"}, names)
	p, err := PresetNamed("cbom")
	require.NoError(t, err)
	assert.Equal(t, "nist-ir-8547", p.Keys[profileKey])
	assert.Equal(t, []string{"cbom"}, PresetNames(report.ScanKindScan))
	assert.Equal(t, []string{"inventory"}, PresetNames(report.ScanKindEndpoint))
}

func TestPresetFor(t *testing.T) {
	cases := []struct {
		name   string
		kind   report.ScanKind
		preset string
		code   string
		want   string
	}{
		{"cbom on scan", report.ScanKindScan, "cbom", "", ""},
		{"inventory on endpoint", report.ScanKindEndpoint, "inventory", "", ""},
		{"inventory on scan", report.ScanKindScan, "inventory", CodePresetKind, "the preset inventory does not apply to vet scan: its presets are cbom"},
		{"cbom on endpoint", report.ScanKindEndpoint, "cbom", CodePresetKind, "the preset cbom does not apply to vet endpoint audit: its presets are inventory"},
		{"unknown on scan", report.ScanKindScan, "sbom", CodePresetUnknown, `unknown preset "sbom": the presets are cbom`},
		{"unknown on endpoint", report.ScanKindEndpoint, "sbom", CodePresetUnknown, `unknown preset "sbom": the presets are inventory`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := PresetFor(tc.kind, tc.preset)
			if tc.code == "" {
				require.NoError(t, err)
				assert.Equal(t, tc.preset, p.Name)
				return
			}
			assert.Equal(t, tc.code, errCode(t, err))
			assert.Equal(t, tc.want, humanError(t, err))
		})
	}
}

func TestInventoryPreset(t *testing.T) {
	l, err := Load(LoadOptions{Preset: "inventory", LookupEnv: env(nil), Plugins: presetPlugins})
	require.NoError(t, err)
	require.NoError(t, l.Validate())
	assert.Equal(t, "all", l.Config.Endpoint.Packages)
	assert.Empty(t, l.Config.Scan.Packages, "the preset never changes a project scan setting")
	assert.False(t, l.Config.PluginEnabled("insights", true))
	assert.False(t, l.Config.PluginEnabled("malysis", true))
	assert.True(t, l.Config.PluginEnabled("actionrefs", true))
	assert.Equal(t, Origin{Layer: LayerPreset, Source: "inventory"}, l.Origins.Of("endpoint.packages"))
}

func TestManagedLockedKeyWinsOverThePreset(t *testing.T) {
	dir := t.TempDir()
	managed := writeFile(t, dir, "managed.yml", "managed:\n  lockdown: true\nplugins:\n  malysis:\n    enabled: true\n  crypto:\n    options:\n      profile: nsa-2026-12\n")
	l, err := Load(LoadOptions{Preset: "cbom", ManagedFile: managed, TrustManaged: trustAll, LookupEnv: env(nil), Plugins: presetPlugins})
	require.NoError(t, err, "a locked key over the preset is no error")
	assert.Empty(t, l.Warnings)
	assert.True(t, l.Config.PluginEnabled("malysis", true))
	assert.Equal(t, "nsa-2026-12", l.Config.PluginOptions("crypto")["profile"])
	assert.Equal(t, LayerManaged, l.Origins.Of(profileKey).Layer)
	assert.False(t, l.Config.PluginEnabled("insights", true), "a key that the managed file does not name keeps the preset")
}
