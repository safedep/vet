package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/model"
)

// exampleCryptoRule is the example rule of docs/policy.md.
const exampleCryptoRule = `finding.family == "crypto" && finding.change == "ADDED" &&
  finding.severity != "info" &&
  finding.crypto.status in ["broken", "not-approved", "quantum-vulnerable"]`

func cryptoInput(change model.Change, severity finding.Severity, c finding.Crypto) Input {
	f := finding.ForFile(finding.Meta{ControlID: "crypto-broken", Family: finding.FamilyCrypto, Severity: severity, Title: "t"},
		finding.Locus{Path: "a.py", StartLine: 3, EndLine: 3}, finding.Key{})
	f.Change = change
	f.Crypto = &c
	return NewInput(&f, nil, nil, now)
}

func TestInputHasTheCryptoFields(t *testing.T) {
	in := cryptoInput(model.ChangeAdded, finding.SeverityLow, finding.Crypto{
		Algorithm: "RSA", Parameter: "2048", KeyBits: 2048, Hash: "SHA-256", Mode: "", Padding: "PSS", Operation: "sign",
		Status: finding.CryptoQuantumVulnerable, Rule: "ir8547/rsa", Profile: "nist-ir-8547", DeprecatedAfter: 2030, DisallowedAfter: 2035, Use: "security",
	})
	vars, err := in.activation()
	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"algorithm": "RSA", "parameter": "2048", "key_bits": float64(2048), "hash": "SHA-256", "padding": "PSS", "operation": "sign",
		"status": "quantum-vulnerable", "rule": "ir8547/rsa", "profile": "nist-ir-8547", "deprecated_after": float64(2030),
		"disallowed_after": float64(2035), "use": "security",
	}, vars["finding"].(map[string]any)["crypto"])

	b, err := InputSchema()
	require.NoError(t, err)
	for _, field := range []string{"crypto", "key_bits", "disallowed_after", "use"} {
		assert.Contains(t, string(b), `"`+field+`"`)
	}
}

func TestCryptoRuleMatchesOnlyAnAddedUse(t *testing.T) {
	broken := finding.Crypto{Algorithm: "MD5", Operation: "hash", Status: finding.CryptoBroken, Rule: "classical/md5", Profile: "nist-ir-8547", Use: "security"}
	quiet := broken
	quiet.Use = "not-security"
	cases := []struct {
		name string
		in   Input
		want bool
	}{
		{"an added broken use", cryptoInput(model.ChangeAdded, finding.SeverityLow, broken), true},
		{"a use of the base", cryptoInput("", finding.SeverityLow, broken), false},
		{"an added use that is not a security use", cryptoInput(model.ChangeAdded, finding.SeverityInfo, quiet), false},
		{"an added acceptable use", cryptoInput(model.ChangeAdded, finding.SeverityLow, finding.Crypto{Algorithm: "SHA-256", Status: finding.CryptoAcceptable}), false},
	}
	e, err := Compile(exampleCryptoRule)
	require.NoError(t, err)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := e.Match(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCryptoFieldIsAbsentForOtherFindings(t *testing.T) {
	e, err := Compile(exampleCryptoRule)
	require.NoError(t, err)
	got, err := e.Match(inputOf(model.EcosystemPyPI, "django", "4.2.0"))
	require.NoError(t, err)
	assert.False(t, got)
}

func TestKeyBitsRule(t *testing.T) {
	e, err := Compile(`finding.family == "crypto" && finding.crypto.algorithm == "RSA" && has(finding.crypto.key_bits) && finding.crypto.key_bits < 3072`)
	require.NoError(t, err)
	cases := []struct {
		name string
		c    finding.Crypto
		want bool
	}{
		{"RSA-2048", finding.Crypto{Algorithm: "RSA", KeyBits: 2048, Status: finding.CryptoQuantumVulnerable}, true},
		{"RSA-3072", finding.Crypto{Algorithm: "RSA", KeyBits: 3072, Status: finding.CryptoQuantumVulnerable}, false},
		{"RSA with no known size", finding.Crypto{Algorithm: "RSA", Status: finding.CryptoQuantumVulnerable}, false},
		{"ECDSA", finding.Crypto{Algorithm: "ECDSA", Parameter: "P-256", KeyBits: 256, Status: finding.CryptoQuantumVulnerable}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := e.Match(cryptoInput(model.ChangeAdded, finding.SeverityLow, tc.c))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
