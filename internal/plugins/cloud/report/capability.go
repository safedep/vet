package report

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"

	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"

	"github.com/safedep/vet/v2/report"
)

// maxCryptoCalls is the number of calls of a crypto asset in one record.
const maxCryptoCalls = 200

// operations maps the crypto operations of vet to the CycloneDX names of the
// contract.
var operations = map[string]cloudreportv1.CryptoAlgorithm_Operation{
	"keygen":    cloudreportv1.CryptoAlgorithm_OPERATION_KEYGEN,
	"sign":      cloudreportv1.CryptoAlgorithm_OPERATION_SIGN,
	"verify":    cloudreportv1.CryptoAlgorithm_OPERATION_VERIFY,
	"encrypt":   cloudreportv1.CryptoAlgorithm_OPERATION_ENCRYPT,
	"decrypt":   cloudreportv1.CryptoAlgorithm_OPERATION_DECRYPT,
	"key-agree": cloudreportv1.CryptoAlgorithm_OPERATION_KEY_AGREE,
	"hash":      cloudreportv1.CryptoAlgorithm_OPERATION_DIGEST,
	"mac":       cloudreportv1.CryptoAlgorithm_OPERATION_TAG,
	"kdf":       cloudreportv1.CryptoAlgorithm_OPERATION_KEYDERIVE,
}

// capabilityRecords maps a capability to its CodeCapability record, then a
// CryptoAsset record for each 200 calls of each of its crypto assets.
func capabilityRecords(c *report.Capability) []*cloudreportv1.CloudReportRecord {
	out := []*cloudreportv1.CloudReportRecord{cloudreportv1.CloudReportRecord_builder{CodeCapability: cloudreportv1.CodeCapability_builder{
		Id: c.ID, Description: c.Description, Vendor: c.Vendor, Product: c.Product, Service: c.Service, Tags: c.Tags,
		Change: changes[c.Change], Occurrences: mapAll(c.Occurrences, occurrence),
		OccurrenceCount: uint32(len(c.Occurrences)), CryptoAssetCount: uint32(len(c.CryptoAssets)),
	}.Build()}.Build()}
	for _, a := range c.CryptoAssets {
		// An asset with no call still gets its record.
		calls := slices.Collect(slices.Chunk(a.Occurrences, maxCryptoCalls))
		if len(calls) == 0 {
			calls = [][]report.CryptoOccurrence{nil}
		}
		for _, part := range calls {
			out = append(out, cloudreportv1.CloudReportRecord_builder{CryptoAsset: cryptoAsset(c.ID, &a, part)}.Build())
		}
	}
	return out
}

func cryptoAsset(capability string, a *report.CryptoAsset, calls []report.CryptoOccurrence) *cloudreportv1.CryptoAsset {
	b := cloudreportv1.CryptoAsset_builder{
		CapabilityId: capability, AssetId: assetID(capability, a),
		Algorithm: algorithm(a.Algorithm, a.Parameter, a.KeyBits, a.Hash, a.Mode, a.Padding, a.Operation),
		Library:   a.Library, Status: cryptoStatuses[a.Status], Rule: a.Rule, Rules: a.Rules, Fix: a.Fix,
		DeprecatedAfter: uint32(a.DeprecatedAfter), DisallowedAfter: uint32(a.DisallowedAfter), Sources: a.Sources,
		OccurrenceCount: uint32(a.Calls()),
		Occurrences: mapAll(calls, func(o report.CryptoOccurrence) *cloudreportv1.CryptoAsset_CryptoOccurrence {
			u := cloudreportv1.CryptoUse_CRYPTO_USE_UNSPECIFIED
			if o.NotSecurity {
				u = cloudreportv1.CryptoUse_CRYPTO_USE_NOT_SECURITY
			}
			return cloudreportv1.CryptoAsset_CryptoOccurrence_builder{
				Occurrence: occurrence(o.Occurrence), Function: o.Function, Change: changes[o.Change], Use: u, Test: o.Test,
			}.Build()
		}),
	}
	if a.Root {
		b.KeyRole = cloudreportv1.KeyRole_KEY_ROLE_CA
	}
	return b.Build()
}

// assetID is the stable id of a crypto asset: the records of one asset join
// by it, and the same asset of a later scan has the same id. It hashes the
// capability, the identity of the asset (the algorithm with its parameters
// and the key role) and the library.
func assetID(capability string, a *report.CryptoAsset) string {
	sum := sha256.Sum256([]byte(capability + "\x00" + a.Key() + "\x00" + a.Library))
	return hex.EncodeToString(sum[:])
}

func algorithm(name, parameter string, keyBits int, hash, mode, padding, operation string) *cloudreportv1.CryptoAlgorithm {
	op := operations[operation]
	if op == cloudreportv1.CryptoAlgorithm_OPERATION_UNSPECIFIED && operation != "" {
		op = cloudreportv1.CryptoAlgorithm_OPERATION_OTHER
	}
	return cloudreportv1.CryptoAlgorithm_builder{
		Name: name, Parameter: parameter, KeyBits: uint32(keyBits), Hash: hash, Mode: mode, Padding: padding, Operation: op,
	}.Build()
}

func occurrence(o report.Occurrence) *cloudreportv1.CodeCapability_Occurrence {
	return cloudreportv1.CodeCapability_Occurrence_builder{
		Location: location(o.File, o.Line, o.Column), Language: o.Language, Callee: o.Callee, Kind: o.Kind,
	}.Build()
}
