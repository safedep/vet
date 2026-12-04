// Package scantest runs the extractors and the controls of a default scan
// in the test process, with no enricher and no network. The evasion corpus
// and the false-positive run share it, so both scan a target as vet scan
// does.
package scantest

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/endpoint/inventory"
	"github.com/safedep/vet/v2/internal/engine"
	"github.com/safedep/vet/v2/internal/plugins/controls"
	"github.com/safedep/vet/v2/internal/plugins/controls/crypto"
	"github.com/safedep/vet/v2/internal/plugins/enrichers"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/codeusage"
	"github.com/safedep/vet/v2/internal/plugins/extractors"
	"github.com/safedep/vet/v2/internal/plugins/sources"
	"github.com/safedep/vet/v2/internal/plugins/sources/endpoint"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// pluginOptions turns each plugin on, with the options of its name.
type pluginOptions map[string]map[string]any

func (pluginOptions) PluginEnabled(string) bool          { return true }
func (pluginOptions) PluginOrigin(string, string) string { return "" }
func (p pluginOptions) PluginOptions(name string) map[string]any {
	if o, ok := p[name]; ok {
		return o
	}
	return map[string]any{}
}

// Directory returns the source of a directory scan of dir.
func Directory(t *testing.T, dir string) plugin.Source {
	t.Helper()
	src, err := sources.New(dir, sources.Options{})
	require.NoError(t, err)
	return src
}

// Endpoint returns the source of vet endpoint audit on a machine whose home
// folder is home, with no inventory scanner.
func Endpoint(home string) plugin.Source {
	return endpoint.New(endpoint.Options{}, endpoint.System{
		Hostname: func() (string, error) { return "scantest", nil },
		Home:     func() (string, error) { return home, nil },
		Scanners: func() ([]inventory.Scanner, error) { return nil, nil },
	})
}

// Scan runs the built-in controls on src and returns the findings.
func Scan(t *testing.T, src plugin.Source) []*finding.Finding {
	t.Helper()
	return ScanAgainst(t, src, "")
}

// ScanAgainst runs the built-in controls on src in pull request mode, with
// base as the base ref, and returns the findings. An empty base gives a full
// scan.
func ScanAgainst(t *testing.T, src plugin.Source, base string) []*finding.Finding {
	t.Helper()
	return run(t, src, base, nil, nil, nil).Findings
}

// CryptoResult is the output of a crypto scan.
type CryptoResult struct {
	Findings     []*finding.Finding
	Capabilities []*report.Capability
}

// ScanCrypto runs the extractors, the codeusage enricher and the built-in
// controls on src with a crypto profile, as vet scan does with
// plugins.crypto.options.profile and no SafeDep enricher. base is the base
// ref of a pull request scan, or "" for a full scan.
func ScanCrypto(t *testing.T, src plugin.Source, profile, base string) CryptoResult {
	t.Helper()
	opts := pluginOptions{crypto.Name: {"profile": profile}}
	p, err := crypto.ProfileOf(plugin.MapConfig(opts[crypto.Name]))
	require.NoError(t, err)
	set, err := enrichers.Build(enrichers.Options{CodeUsage: &codeusage.Options{BaseRef: base, Crypto: p}, NoInsights: true, NoMalysis: true})
	require.NoError(t, err)
	defer func() { assert.NoError(t, set.Close()) }()
	var es []engine.Enricher
	for _, spec := range set.Specs {
		es = append(es, engine.Enricher{Name: spec.Name, Version: spec.Version, TTL: spec.TTL, Plugin: spec.Plugin, Local: spec.Local, Keep: spec.Keep, Whole: spec.Whole})
	}
	return run(t, src, base, opts, es, crypto.Info(p))
}

// run runs a scan in the test process and returns its findings and
// capabilities.
func run(t *testing.T, src plugin.Source, base string, opts pluginOptions, es []engine.Enricher, info *report.CryptoInfo) CryptoResult {
	t.Helper()
	ctx := context.Background()
	built, err := controls.Build(opts)
	require.NoError(t, err)
	cs := make([]engine.Control, 0, len(built))
	for _, c := range built {
		cs = append(cs, engine.Control{ID: c.Name, Plugin: c.Plugin})
	}
	store, err := state.Open(ctx, state.Options{StateDir: t.TempDir()})
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	res, err := engine.Run(ctx, engine.Options{
		Store: store, Source: src, Controls: cs, Enrichers: es, Crypto: info,
		Extractors:  func(plugin.ArtifactKind) ([]plugin.Extractor, error) { return extractors.For(model.PackagesDeclared) },
		OptionsHash: "scantest", VetVersion: "test", BatchSize: 10, BaseRef: base,
	})
	require.NoError(t, err)
	defer func() { assert.NoError(t, res.Scan.Close()) }()
	var out CryptoResult
	for f, err := range res.Scan.Findings(ctx, plugin.FindingQuery{}) {
		require.NoError(t, err)
		out.Findings = append(out.Findings, f)
	}
	for c, err := range res.Scan.Capabilities(ctx) {
		require.NoError(t, err)
		out.Capabilities = append(out.Capabilities, c)
	}
	return out
}

// ControlIDs returns the sorted control ids of findings, each one once.
func ControlIDs(fs []*finding.Finding) []string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.ControlID)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}
