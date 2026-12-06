package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	assert.Equal(t, []string{"cbom"}, names)
	p, err := PresetNamed("cbom")
	require.NoError(t, err)
	assert.Equal(t, "nist-ir-8547", p.Keys[profileKey])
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
