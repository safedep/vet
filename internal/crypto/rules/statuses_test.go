package rules_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/crypto/rules"
)

// TestStatusesAgree keeps the statuses of the rules equal to the crypto
// statuses of a finding. rules imports no finding, so this test ties the
// two lists.
func TestStatusesAgree(t *testing.T) {
	var got []string
	for _, s := range rules.Statuses() {
		got = append(got, string(s))
	}
	var want []string
	for _, s := range finding.CryptoStatuses() {
		want = append(want, string(s))
	}
	assert.Equal(t, want, got)
}
