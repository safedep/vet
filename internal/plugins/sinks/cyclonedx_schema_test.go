package sinks_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/require"

	cryptonames "github.com/safedep/vet/v2/internal/crypto/names"
	"github.com/safedep/vet/v2/internal/plugins/sinks"
	"github.com/safedep/vet/v2/plugin/plugintest"
	"github.com/safedep/vet/v2/report"
)

// TestCycloneDXMatchesSchema checks the cyclonedx report against the
// CycloneDX 1.7 JSON schema. testdata/cyclonedx-1.7 holds the schema files
// of github.com/CycloneDX/specification.
func TestCycloneDXMatchesSchema(t *testing.T) {
	c := jsonschema.NewCompiler()
	for _, f := range []string{"bom-1.7", "spdx", "jsf-0.82", "cryptography-defs"} {
		data, err := os.ReadFile(filepath.Join("testdata", "cyclonedx-1.7", f+".schema.json"))
		require.NoError(t, err)
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		require.NoError(t, err)
		require.NoError(t, c.AddResource("http://cyclonedx.org/schema/"+f+".schema.json", doc))
	}
	schema, err := c.Compile("http://cyclonedx.org/schema/bom-1.7.schema.json")
	require.NoError(t, err)

	reports := map[string]func() *plugintest.MemState{
		"empty":        func() *plugintest.MemState { return &plugintest.MemState{} },
		"sample":       plugintest.SampleReport,
		"pull-request": pullRequest,
		"clean":        clean,
		"crypto":       plugintest.CryptoReport,
		"crypto-names": everyCryptoName,
	}
	for name, build := range reports {
		t.Run(name, func(t *testing.T) {
			s, err := sinks.Builtin().New("cyclonedx", nil)
			require.NoError(t, err)
			bom, err := jsonschema.UnmarshalJSON(bytes.NewReader(plugintest.TestSink(t, s, build())))
			require.NoError(t, err)
			require.NoError(t, schema.Validate(bom))
		})
	}
}

// everyCryptoName is a report with one crypto asset for each canonical
// algorithm with each operation, curve, mode and padding of vet, so the
// schema test sees each value that the CycloneDX sink can write.
func everyCryptoName() *plugintest.MemState {
	var assets []report.CryptoAsset
	occ := []report.CryptoOccurrence{{Occurrence: report.Occurrence{File: "a.go", Line: 1, Callee: "x//y"}}}
	add := func(a report.CryptoAsset) {
		a.Occurrences = occ
		assets = append(assets, a)
	}
	for _, alg := range cryptonames.Known() {
		add(report.CryptoAsset{Algorithm: alg})
		for _, op := range cryptonames.Operations() {
			add(report.CryptoAsset{Algorithm: alg, Operation: op, Hash: "SHA-256"})
		}
	}
	for _, c := range cryptonames.Curves() {
		for _, alg := range []string{"ECDSA", "ECDH", "EC"} {
			add(report.CryptoAsset{Algorithm: alg, Parameter: c})
		}
	}
	for _, m := range cryptonames.Modes() {
		add(report.CryptoAsset{Algorithm: "AES", Parameter: "256", Mode: m})
	}
	for _, pd := range cryptonames.Paddings() {
		add(report.CryptoAsset{Algorithm: "RSA", Parameter: "2048", Padding: pd})
		add(report.CryptoAsset{Algorithm: "RSA", Padding: pd, Operation: "sign"})
		add(report.CryptoAsset{Algorithm: "RSA", Padding: pd, Operation: "encrypt"})
	}
	add(report.CryptoAsset{})
	s := &plugintest.MemState{}
	s.CapabilityList = []*report.Capability{{
		ID: "crypto.all", Product: "all", Service: "all", Tags: []string{"cryptography"},
		Occurrences: []report.Occurrence{{File: "a.go", Line: 1, Callee: "x//y"}}, CryptoAssets: assets,
	}}
	return s
}
