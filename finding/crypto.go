package finding

import "slices"

// CryptoStatus is the judgement of a crypto asset under a crypto profile.
type CryptoStatus string

const (
	CryptoBroken            CryptoStatus = "broken"
	CryptoNotApproved       CryptoStatus = "not-approved"
	CryptoQuantumVulnerable CryptoStatus = "quantum-vulnerable"
	CryptoAcceptable        CryptoStatus = "acceptable"
	CryptoUnknown           CryptoStatus = "unknown"
)

// CryptoStatuses returns every crypto status, the most severe first.
func CryptoStatuses() []CryptoStatus {
	return []CryptoStatus{CryptoBroken, CryptoNotApproved, CryptoQuantumVulnerable, CryptoAcceptable, CryptoUnknown}
}

// Valid reports whether the status is in the closed set.
func (s CryptoStatus) Valid() bool { return slices.Contains(CryptoStatuses(), s) }

// Crypto holds the crypto facts of a finding of the crypto family.
type Crypto struct {
	Algorithm       string       `json:"algorithm"`
	Parameter       string       `json:"parameter,omitempty"`
	KeyBits         int          `json:"key_bits,omitempty"`
	Hash            string       `json:"hash,omitempty"`
	Mode            string       `json:"mode,omitempty"`
	Padding         string       `json:"padding,omitempty"`
	Operation       string       `json:"operation,omitempty"`
	Status          CryptoStatus `json:"status"`
	Rule            string       `json:"rule"`
	Profile         string       `json:"profile"`
	DeprecatedAfter int          `json:"deprecated_after,omitempty"`
	DisallowedAfter int          `json:"disallowed_after,omitempty"`
	// Use is security or not-security, from the crypto use checks.
	Use string `json:"use"`
}
