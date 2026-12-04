package finding

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCompare(t *testing.T) {
	fs := []*Finding{
		{ID: "f-2", ControlID: "b", Severity: SeverityLow},
		{ID: "f-3", ControlID: "a", Severity: SeverityLow},
		{ID: "f-1", ControlID: "a", Severity: SeverityLow},
		{ID: "f-9", ControlID: "z", Severity: SeverityCritical},
		{ID: "f-5", ControlID: "y", Severity: SeverityHigh, Attack: &Attack{}},
	}
	slices.SortFunc(fs, Compare)
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	assert.Equal(t, []string{"f-5", "f-9", "f-1", "f-3", "f-2"}, ids, "an attack comes before a more severe finding")
}

// TestCompareSortsTheMoreSevereCryptoStatusFirst holds the order of two
// crypto findings of one severity by their status, not by their control
// ids.
func TestCompareSortsTheMoreSevereCryptoStatusFirst(t *testing.T) {
	fs := []*Finding{
		{ID: "f-1", ControlID: "a-quantum", Severity: SeverityLow, Crypto: &Crypto{Status: CryptoQuantumVulnerable}},
		{ID: "f-2", ControlID: "b-other", Severity: SeverityLow},
		{ID: "f-3", ControlID: "z-broken", Severity: SeverityLow, Crypto: &Crypto{Status: CryptoNotApproved}},
		{ID: "f-4", ControlID: "z-broken", Severity: SeverityLow, Crypto: &Crypto{Status: CryptoBroken}},
		{ID: "f-5", ControlID: "z-broken", Severity: SeverityInfo, Crypto: &Crypto{Status: CryptoBroken}},
	}
	slices.SortFunc(fs, Compare)
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	assert.Equal(t, []string{"f-2", "f-4", "f-3", "f-1", "f-5"}, ids,
		"the severity comes first, then the crypto findings as one group in the order of their status")
}
