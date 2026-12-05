package report

import (
	"strconv"
	"strings"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/model"
)

// CryptoAsset is one algorithm with its parameter, hash, mode, padding and
// operation, as the code of the target uses it.
type CryptoAsset struct {
	// Algorithm is empty when vet does not know it, as for crypto-js SHA3
	// or for a name that a parser cannot read.
	Algorithm string `json:"algorithm,omitempty"`
	// Parameter is the key size, the curve or the parameter set, as 2048,
	// P-256 or ML-KEM-768. It is empty when vet does not know the value.
	Parameter string `json:"parameter,omitempty"`
	KeyBits   int    `json:"key_bits,omitempty"`
	Hash      string `json:"hash,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Padding   string `json:"padding,omitempty"`
	Operation string `json:"operation,omitempty"`
	// Root marks a key that the code makes for a root or CA certificate.
	Root bool `json:"root,omitempty"`
	// Library is the package that owns the callee with its version, as
	// "cryptography 43.0.1", or "stdlib".
	Library string `json:"library,omitempty"`

	// The fields below are set only when the scan has a crypto profile.
	Status          finding.CryptoStatus `json:"status,omitempty"`
	Rule            string               `json:"rule,omitempty"`
	Rules           []string             `json:"rules,omitempty"`
	Fix             string               `json:"fix,omitempty"`
	DeprecatedAfter int                  `json:"deprecated_after,omitempty"`
	DisallowedAfter int                  `json:"disallowed_after,omitempty"`
	Sources         []string             `json:"sources,omitempty"`

	// Occurrences are the calls of the asset. A scan keeps all of them. A
	// report file keeps the first MaxReportOccurrences, in file and line
	// order.
	Occurrences []CryptoOccurrence `json:"occurrences"`
	// OccurrenceCount is the number of all the calls of the asset. A report
	// file sets it. A scan with no crypto profile keeps only the calls of a
	// report file, and sets it when it cuts calls.
	OccurrenceCount int `json:"occurrence_count,omitempty"`
}

// Calls returns the number of all the calls of the asset, also when the
// asset keeps only the first of them.
func (a *CryptoAsset) Calls() int { return max(a.OccurrenceCount, len(a.Occurrences)) }

// MaxReportOccurrences bounds the calls of one crypto asset in a report
// file, so a target with many calls of one algorithm gives a report of a
// usable size.
const MaxReportOccurrences = 1000

// ForReport returns the record as a report file writes it. Each crypto
// asset of a capability keeps at most MaxReportOccurrences occurrences, and
// OccurrenceCount holds the number of all of them. The record of the scan
// does not change, so the findings and the change of each call keep every
// occurrence.
func (r *Record) ForReport() *Record {
	if r.Capability == nil || len(r.Capability.CryptoAssets) == 0 {
		return r
	}
	c := *r.Capability
	c.CryptoAssets = make([]CryptoAsset, len(r.Capability.CryptoAssets))
	for i, a := range r.Capability.CryptoAssets {
		a.OccurrenceCount = a.Calls()
		a.Occurrences = a.Occurrences[:min(len(a.Occurrences), MaxReportOccurrences)]
		c.CryptoAssets[i] = a
	}
	out := *r
	out.Capability = &c
	return &out
}

// CryptoOccurrence is one call that uses a crypto asset.
type CryptoOccurrence struct {
	Occurrence
	// Function is the function that holds the call, as Signer.sign.
	Function string `json:"function,omitempty"`
	// Change is set in pull request mode: ADDED or UNCHANGED.
	Change model.Change `json:"change,omitempty"`
	// NotSecurity is true when the call says that it is not a security
	// use, as usedforsecurity=False.
	NotSecurity bool `json:"not_security,omitempty"`
	// Test is true for a call in a test file.
	Test bool `json:"test,omitempty"`
}

// keySeparator joins the parts of an asset key. No canonical crypto name
// holds it, so a name with a slash, as SHA-512/256, keeps its parts apart.
const keySeparator = "|"

// Key returns the asset key: algorithm, parameter, hash, mode, padding,
// operation and root. Two assets of one capability never have one key.
func (a *CryptoAsset) Key() string {
	root := ""
	if a.Root {
		root = "root"
	}
	return strings.Join([]string{a.Algorithm, a.Parameter, a.Hash, a.Mode, a.Padding, a.Operation, root}, keySeparator)
}

// sizedAlgorithms take a key size and curvedAlgorithms a curve, so a label
// can say that the value is unknown. report imports nothing from
// internal, so this short list stays here and not in the crypto names.
var (
	sizedAlgorithms  = map[string]bool{"RSA": true, "DSA": true, "DH": true}
	curvedAlgorithms = map[string]bool{"ECDSA": true, "ECDH": true, "EC": true}
)

// NeedsParameter reports an algorithm that takes a key size or a curve,
// so an asset with no parameter has an unknown one.
func NeedsParameter(algorithm string) bool {
	return sizedAlgorithms[algorithm] || curvedAlgorithms[algorithm]
}

// keyedAlgorithms name their hash in the name, as HMAC-SHA-256.
var keyedAlgorithms = map[string]bool{"HMAC": true, "HKDF": true, "PBKDF2": true}

// Label names the asset for a person, as "RSA-2048", "ECDSA P-256",
// "AES-256-GCM", "HMAC-MD5", "RSA (size ?) with SHA-1" or
// "unknown algorithm (keygen)".
func (a *CryptoAsset) Label() string {
	if a.Algorithm == "" && a.Operation != "" {
		return "unknown algorithm (" + a.Operation + ")"
	}
	if a.Algorithm == "" {
		return "unknown algorithm"
	}
	label := a.Algorithm
	switch {
	case a.Parameter == "" && sizedAlgorithms[a.Algorithm]:
		label += " (size ?)"
	case a.Parameter == "" && curvedAlgorithms[a.Algorithm]:
		label += " (curve ?)"
	case strings.HasPrefix(a.Parameter, a.Algorithm):
		label = a.Parameter
	case a.Parameter != "" && isBits(a.Parameter):
		label += "-" + a.Parameter
	case a.Parameter != "":
		label += " " + a.Parameter
	}
	if a.Mode != "" {
		label += "-" + a.Mode
	}
	switch {
	case a.Hash == "":
	case keyedAlgorithms[a.Algorithm]:
		label += "-" + a.Hash
	default:
		label += " with " + a.Hash
	}
	return label
}

func isBits(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n > 0
}

// CryptoInfo says which crypto profile and rules judged the scan.
type CryptoInfo struct {
	Profile      string `json:"profile"`
	RulesVersion int    `json:"rules_version"`
}
