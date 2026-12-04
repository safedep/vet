package plugintest

import (
	"fmt"
	"slices"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/report"
)

// CryptoReport returns a fixed report of a scan with the crypto profile
// nist-ir-8547: one broken MD5 call, quantum-vulnerable RSA and ECDSA calls,
// an acceptable SHA-256 call and a call with an unknown algorithm. Each
// broken or quantum-vulnerable call has a finding. Sink tests render it.
func CryptoReport() *MemState {
	occ := func(file string, line int, callee, function string) report.CryptoOccurrence {
		return report.CryptoOccurrence{
			Occurrence: report.Occurrence{File: file, Line: line, Column: 5, Language: "python", Callee: callee},
			Function:   function,
		}
	}
	md5 := report.CryptoAsset{
		Algorithm: "MD5", Operation: "hash", Library: "stdlib", Status: finding.CryptoBroken, Rule: "classical/md5",
		Rules: []string{"classical/md5"}, Fix: "Use SHA-256 for integrity.", Sources: []string{"https://www.rfc-editor.org/rfc/rfc6151"},
		Occurrences: []report.CryptoOccurrence{occ("src/cache.py", 3, "hashlib//md5", "key")},
	}
	sha256 := report.CryptoAsset{
		Algorithm: "SHA-256", Operation: "hash", Library: "stdlib", Status: finding.CryptoAcceptable, Rule: "ir8547/sha2",
		Rules: []string{"ir8547/sha2"}, Occurrences: []report.CryptoOccurrence{occ("src/cache.py", 9, "hashlib//sha256", "key")},
	}
	quantum := func(alg, param string, keyBits int, op, callee string, occs ...report.CryptoOccurrence) report.CryptoAsset {
		return report.CryptoAsset{
			Algorithm: alg, Parameter: param, KeyBits: keyBits, Operation: op, Library: "cryptography 43.0.1",
			Status: finding.CryptoQuantumVulnerable, Rule: "ir8547/" + map[string]string{"RSA": "rsa", "ECDSA": "ecdsa"}[alg],
			Rules: []string{"ir8547/" + map[string]string{"RSA": "rsa", "ECDSA": "ecdsa"}[alg]}, Fix: "Use ML-DSA-65.",
			DeprecatedAfter: 2030, DisallowedAfter: 2035, Sources: []string{"https://doi.org/10.6028/NIST.IR.8547"}, Occurrences: occs,
		}
	}
	rsaKey := quantum("RSA", "2048", 2048, "keygen", "rsa//generate_private_key",
		occ("src/keys.py", 4, "rsa//generate_private_key", "make"), occ("src/keys.py", 12, "rsa//generate_private_key", "rotate"))
	rsaSign := quantum("RSA", "", 0, "sign", "rsa//sign", occ("src/sign.py", 7, "rsa//sign", "sign"))
	ecdsa := quantum("ECDSA", "P-256", 256, "keygen", "ec//generate_private_key", occ("src/keys.py", 20, "ec//generate_private_key", "make_ec"))
	unknown := report.CryptoAsset{
		Operation: "hash", Library: "stdlib", Status: finding.CryptoUnknown,
		Occurrences: []report.CryptoOccurrence{occ("src/digest.py", 5, "hashlib//new", "digest")},
	}

	var findings []*finding.Finding
	add := func(id string, a report.CryptoAsset, title string) {
		for i, o := range a.Occurrences {
			f := finding.ForFile(finding.Meta{
				ControlID: id, Family: finding.FamilyCrypto, Severity: finding.SeverityLow, Confidence: finding.ConfidenceMedium, Title: title,
			}, finding.Locus{Path: o.File, StartLine: o.Line, EndLine: o.Line}, finding.Key{Discriminator: fmt.Sprintf("%s\x00%s", a.Key(), o.Function), Occurrence: i})
			f.Crypto = &finding.Crypto{
				Algorithm: a.Algorithm, Parameter: a.Parameter, KeyBits: a.KeyBits, Operation: a.Operation, Status: a.Status,
				Rule: a.Rule, Profile: "nist-ir-8547", DeprecatedAfter: a.DeprecatedAfter, DisallowedAfter: a.DisallowedAfter, Use: "security",
			}
			f.Remediation = &finding.Remediation{Summary: a.Fix}
			findings = append(findings, &f)
		}
	}
	add("crypto-broken", md5, "MD5 (hash) is broken")
	add("crypto-quantum-vulnerable", rsaKey, "RSA-2048 (keygen) is quantum-vulnerable")
	add("crypto-quantum-vulnerable", rsaSign, "RSA (size ?) (sign) is quantum-vulnerable")
	add("crypto-quantum-vulnerable", ecdsa, "ECDSA P-256 (keygen) is quantum-vulnerable")

	s := &MemState{
		FindingList: findings,
		CapabilityList: []*report.Capability{
			{
				ID: "crypto.by-name.hash", Description: "Hash function that the call names by a string", Product: "Hash by name", Service: "Hash by name",
				Tags: []string{"cryptography", "hash"}, Occurrences: []report.Occurrence{unknown.Occurrences[0].Occurrence}, CryptoAssets: []report.CryptoAsset{unknown},
			},
			{
				ID: "crypto.ecdsa", Description: "Elliptic curve signatures (ECDSA)", Product: "ECDSA", Service: "ECDSA",
				Tags: []string{"cryptography", "signature"}, Occurrences: []report.Occurrence{ecdsa.Occurrences[0].Occurrence}, CryptoAssets: []report.CryptoAsset{ecdsa},
			},
			{
				ID: "crypto.md5", Description: "MD5 message digest", Product: "MD5", Service: "MD5",
				Tags: []string{"cryptography", "hash", "weak"}, Occurrences: []report.Occurrence{md5.Occurrences[0].Occurrence}, CryptoAssets: []report.CryptoAsset{md5},
			},
			{
				ID: "crypto.rsa", Description: "RSA public key cryptography", Product: "RSA", Service: "RSA",
				Tags:         []string{"cryptography", "signature"},
				Occurrences:  []report.Occurrence{rsaKey.Occurrences[0].Occurrence, rsaSign.Occurrences[0].Occurrence, rsaKey.Occurrences[1].Occurrence},
				CryptoAssets: []report.CryptoAsset{rsaSign, rsaKey},
			},
			{
				ID: "crypto.sha256", Description: "SHA-256 message digest", Product: "SHA-256", Service: "SHA-256",
				Tags: []string{"cryptography", "hash"}, Occurrences: []report.Occurrence{sha256.Occurrences[0].Occurrence}, CryptoAssets: []report.CryptoAsset{sha256},
			},
		},
	}
	h := *s.Header()
	h.Scan.Crypto = &report.CryptoInfo{Profile: "nist-ir-8547", RulesVersion: 4}
	h.Controls = slices.Concat(h.Controls, []report.ControlName{{ID: "crypto-broken", Title: "Broken or not approved crypto"}, {ID: "crypto-quantum-vulnerable", Title: "Quantum-vulnerable crypto"}})
	s.HeaderValue = &h
	return s
}
