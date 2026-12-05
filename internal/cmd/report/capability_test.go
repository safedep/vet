package report

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/tui/output"
	"github.com/safedep/vet/v2/internal/tui/printer"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

func TestCapabilityRows(t *testing.T) {
	caps := []*report.Capability{
		{ID: "openai.client", Product: "OpenAI SDK", Tags: []string{"ai", "llm"}, Change: model.ChangeAdded, Occurrences: []report.Occurrence{
			{File: "a.py", Line: 3, Callee: "openai//OpenAI"}, {File: "b.py", Line: 7, Callee: "openai//OpenAI"},
		}},
		{ID: "crypto.md5", Product: "MD5", Tags: []string{"cryptography", "weak"}},
	}
	cases := []struct {
		name    string
		delta   bool
		headers []string
		first   []string
	}{
		{"full scan", false, []string{"KIND", "CAPABILITY", "TAGS", "WHERE", "CALL"}, []string{"AI", "OpenAI SDK", "llm", "a.py:3", "openai//OpenAI"}},
		{"pull request", true, []string{"KIND", "CAPABILITY", "TAGS", "CHANGE", "WHERE", "CALL"}, []string{"AI", "OpenAI SDK", "llm", "added", "a.py:3", "openai//OpenAI"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := header(false)
			if tc.delta {
				h.Scan.Mode = report.ScanModeDelta
			}
			rows := capabilityRows(caps, h)
			assert.Equal(t, tc.headers, rows.Headers)
			require.Len(t, rows.Rows, 3, "one row for each code site, and one for a capability with none")
			assert.Equal(t, tc.first, rows.Rows[0])
			assert.Equal(t, "b.py:7", rows.Rows[1][len(tc.headers)-2])
			assert.Equal(t, "CRYPTO", rows.Rows[2][0])
		})
	}
}

func TestHasTagsKeepsCapabilitiesWithEveryTag(t *testing.T) {
	md5 := &report.Capability{Tags: []string{"cryptography", "hash", "weak"}}
	assert.True(t, hasTags(md5, nil))
	assert.True(t, hasTags(md5, []string{"cryptography", "weak"}))
	assert.False(t, hasTags(md5, []string{"ai"}))
}

// cryptoCaps are a judged RSA capability with two assets, and an AI
// capability.
func cryptoCaps() []*report.Capability {
	occ := func(file string, line int) report.CryptoOccurrence {
		return report.CryptoOccurrence{Occurrence: report.Occurrence{File: file, Line: line, Callee: "rsa//generate_private_key"}}
	}
	return []*report.Capability{
		{ID: "openai.client", Product: "OpenAI SDK", Tags: []string{"ai", "llm"}, Occurrences: []report.Occurrence{{File: "a.py", Line: 3, Callee: "openai//OpenAI"}}},
		{
			ID: "crypto.rsa", Product: "RSA", Tags: []string{"cryptography", "signature"},
			Occurrences: []report.Occurrence{{File: "k.py", Line: 4}, {File: "k.py", Line: 9}, {File: "s.py", Line: 2}},
			CryptoAssets: []report.CryptoAsset{
				{Algorithm: "RSA", Parameter: "1024", Operation: "keygen", Status: finding.CryptoBroken, Occurrences: []report.CryptoOccurrence{occ("k.py", 4)}},
				{Algorithm: "RSA", Parameter: "2048", Operation: "keygen", Status: finding.CryptoQuantumVulnerable, Occurrences: []report.CryptoOccurrence{occ("k.py", 9), occ("s.py", 2)}},
			},
		},
	}
}

func header(profile bool) *report.Header {
	h := &report.Header{}
	if profile {
		h.Scan.Crypto = &report.CryptoInfo{Profile: "nist-ir-8547", RulesVersion: 4}
	}
	return h
}

func TestCapabilityRowsWithAProfile(t *testing.T) {
	rows := capabilityRows(cryptoCaps(), header(true))
	assert.Equal(t, []string{"KIND", "CAPABILITY", "TAGS", "ASSET", "STATUS", "WHERE", "CALL"}, rows.Headers)
	assert.Equal(t, [][]string{
		{"AI", "OpenAI SDK", "llm", "", "", "a.py:3", "openai//OpenAI"},
		{"CRYPTO", "RSA", "signature", "RSA-1024 (keygen)", "broken", "k.py:4", "rsa//generate_private_key"},
		{"CRYPTO", "RSA", "signature", "RSA-2048 (keygen)", "quantum-vulnerable", "k.py:9", "rsa//generate_private_key"},
		{"CRYPTO", "RSA", "signature", "RSA-2048 (keygen)", "quantum-vulnerable", "s.py:2", "rsa//generate_private_key"},
	}, rows.Rows)
	assert.Empty(t, rows.Footer)
}

func TestCapabilityRowsSayHowManyCallsAReportFileCut(t *testing.T) {
	caps := cryptoCaps()
	caps[1].CryptoAssets[1].OccurrenceCount = 1100
	rows := capabilityRows(caps, header(true))
	assert.Len(t, rows.Rows, 4)
	assert.Equal(t, "The report file lists the first 1000 calls of an asset, so 1098 calls are not in the list", rows.Footer)
}

func TestStatusTagKeepsOnlyThatStatus(t *testing.T) {
	caps := keepTags(cryptoCaps(), []string{"quantum-vulnerable"})
	require.Len(t, caps, 1)
	require.Len(t, caps[0].CryptoAssets, 1)
	assert.Equal(t, "2048", caps[0].CryptoAssets[0].Parameter)
	assert.Len(t, capabilityRows(caps, header(true)).Rows, 2)

	assert.Len(t, keepTags(cryptoCaps(), []string{"cryptography", "broken"}), 1)
	assert.Empty(t, keepTags(cryptoCaps(), []string{"ai", "broken"}))
	assert.Len(t, keepTags(cryptoCaps(), nil), 2)
	assert.Len(t, cryptoCaps()[1].CryptoAssets, 2, "keepTags does not change its input")
}

func TestHintLineWithNoProfile(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, printCapabilities(printer.New(printer.Table, printer.WithWriter(&out)), header(false), cryptoCaps(), nil, nil))
	assert.Contains(t, out.String(), "Set plugins.crypto.options.profile to judge these uses")
}

func TestNoHintLineForJSON(t *testing.T) {
	for _, f := range []printer.Format{printer.JSON, printer.JSONL} {
		var out bytes.Buffer
		require.NoError(t, printCapabilities(printer.New(f, printer.WithWriter(&out)), header(false), cryptoCaps(), nil, nil))
		assert.NotContains(t, out.String(), "plugins.crypto.options.profile", f)
	}
}

func TestNoHintLineWithNoCryptoCapability(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, printCapabilities(printer.New(printer.Table, printer.WithWriter(&out)), header(false), cryptoCaps()[:1], nil, nil))
	assert.NotContains(t, out.String(), "plugins.crypto.options.profile")
	assert.Empty(t, capabilityRows(cryptoCaps(), header(true)).Footer, "a scan with a profile has no hint")
}

func TestStatusTagWithNoProfileGivesTheHint(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, printCapabilities(printer.New(printer.Table, printer.WithWriter(&out)), header(false), cryptoCaps(), []string{"quantum-vulnerable"}, nil))
	assert.Contains(t, out.String(), noProfileHint)
	assert.NotContains(t, out.String(), "The scan has no capability")
}

func TestStatusTagWithNoProfileGivesTheHintInPlainOutput(t *testing.T) {
	var out bytes.Buffer
	var hint []string
	h := func(format string, args ...any) error {
		hint = append(hint, fmt.Sprintf(format, args...))
		return nil
	}
	caps := cryptoCaps()
	for _, c := range caps {
		for i := range c.CryptoAssets {
			c.CryptoAssets[i].Status = ""
		}
	}
	require.NoError(t, printCapabilities(printer.New(printer.Plain, printer.WithWriter(&out)), header(false), caps, []string{"broken"}, h))
	assert.Equal(t, []string{noProfileHint}, hint)
}

func TestCapabilityListKeepsStatusAndWhereOnANarrowTerminal(t *testing.T) {
	caps := cryptoCaps()
	caps[1].CryptoAssets[1].Occurrences[0].File = "app/auth/passwords/very/long/path/of/the/module/keys.py"
	for _, width := range []int{80, 120} {
		output.SetWidthOverride(width)
		t.Cleanup(func() { output.SetWidthOverride(0) })
		var out bytes.Buffer
		require.NoError(t, printCapabilities(printer.New(printer.Table, printer.WithWriter(&out), printer.WithMode(output.Plain)), header(true), caps, []string{"quantum-vulnerable"}, nil))
		assert.Contains(t, out.String(), "quantum-vulnerable", width)
		assert.Contains(t, out.String(), "keys.py:9", width)
		assert.Contains(t, out.String(), "s.py:2", width)
	}
}
