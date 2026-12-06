package finding

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/model"
)

func TestCryptoStatusValid(t *testing.T) {
	assert.Equal(t, []CryptoStatus{CryptoBroken, CryptoNotApproved, CryptoQuantumVulnerable, CryptoAcceptable, CryptoUnknown}, CryptoStatuses())
	for _, s := range CryptoStatuses() {
		assert.True(t, s.Valid(), s)
	}
	for _, s := range []CryptoStatus{"", "weak", "Broken"} {
		assert.False(t, s.Valid(), s)
	}
}

func TestFamilyCryptoIsAFamily(t *testing.T) {
	assert.True(t, FamilyCrypto.Valid())
	assert.Contains(t, Families(), FamilyCrypto)
}

func TestValidateRejectsABadCryptoStatus(t *testing.T) {
	f := ForFile(Meta{ControlID: "crypto-broken", Family: FamilyCrypto, Severity: SeverityLow, Title: "MD5 (hash) is broken"},
		Locus{Path: "a.py", StartLine: 3, EndLine: 3}, Key{})
	f.Crypto = &Crypto{Algorithm: "MD5", Status: CryptoBroken, Rule: "classical/md5", Profile: "nist-ir-8547", Use: "security"}
	require.NoError(t, f.Validate())
	f.Crypto.Status = "weak"
	assert.Error(t, f.Validate())
	f.Crypto.Status = ""
	assert.Error(t, f.Validate())
	f.Crypto = nil
	f.Change = model.ChangeAdded
	assert.NoError(t, f.Validate())
}
