package report

import (
	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/crypto/use"
	"github.com/safedep/vet/v2/model"
)

var (
	severities = map[finding.Severity]cloudreportv1.Severity{
		finding.SeverityCritical: cloudreportv1.Severity_SEVERITY_CRITICAL,
		finding.SeverityHigh:     cloudreportv1.Severity_SEVERITY_HIGH,
		finding.SeverityMedium:   cloudreportv1.Severity_SEVERITY_MEDIUM,
		finding.SeverityLow:      cloudreportv1.Severity_SEVERITY_LOW,
		finding.SeverityInfo:     cloudreportv1.Severity_SEVERITY_INFO,
	}
	// confidences maps a finding confidence, and the same words of a
	// malware analysis and of a path hop.
	confidences = map[string]cloudreportv1.Confidence{
		string(finding.ConfidenceHigh):   cloudreportv1.Confidence_CONFIDENCE_HIGH,
		string(finding.ConfidenceMedium): cloudreportv1.Confidence_CONFIDENCE_MEDIUM,
		string(finding.ConfidenceLow):    cloudreportv1.Confidence_CONFIDENCE_LOW,
	}
	gateActions = map[finding.GateAction]cloudreportv1.Finding_GateRecord_Action{
		finding.GateActionFail: cloudreportv1.Finding_GateRecord_ACTION_FAIL,
		finding.GateActionWarn: cloudreportv1.Finding_GateRecord_ACTION_WARN,
	}
	reachLevelsOfFinding = map[finding.ReachLevel]cloudreportv1.Finding_Reach_Level{
		finding.ReachCalled:    cloudreportv1.Finding_Reach_LEVEL_CALLED,
		finding.ReachNotCalled: cloudreportv1.Finding_Reach_LEVEL_NOT_CALLED,
		finding.ReachImported:  cloudreportv1.Finding_Reach_LEVEL_IMPORTED,
		finding.ReachUnused:    cloudreportv1.Finding_Reach_LEVEL_UNUSED,
		finding.ReachUnknown:   cloudreportv1.Finding_Reach_LEVEL_UNKNOWN,
	}
	cryptoStatuses = map[finding.CryptoStatus]cloudreportv1.CryptoStatus{
		finding.CryptoBroken:            cloudreportv1.CryptoStatus_CRYPTO_STATUS_BROKEN,
		finding.CryptoNotApproved:       cloudreportv1.CryptoStatus_CRYPTO_STATUS_NOT_APPROVED,
		finding.CryptoQuantumVulnerable: cloudreportv1.CryptoStatus_CRYPTO_STATUS_QUANTUM_VULNERABLE,
		finding.CryptoAcceptable:        cloudreportv1.CryptoStatus_CRYPTO_STATUS_ACCEPTABLE,
		finding.CryptoUnknown:           cloudreportv1.CryptoStatus_CRYPTO_STATUS_UNKNOWN,
	}
	cryptoUses = map[string]cloudreportv1.CryptoUse{
		string(use.Security):    cloudreportv1.CryptoUse_CRYPTO_USE_SECURITY,
		string(use.NotSecurity): cloudreportv1.CryptoUse_CRYPTO_USE_NOT_SECURITY,
	}
)

func findingOf(f *finding.Finding) *cloudreportv1.Finding {
	b := cloudreportv1.Finding_builder{
		Id: f.ID, ControlId: f.ControlID, Family: string(f.Family), Severity: severities[f.Severity],
		Confidence: confidences[string(f.Confidence)], Change: changes[f.Change], Title: f.Title,
		Description: f.Description, References: f.References, Advisory: f.Advisory, Malware: malware(f.Malware),
		Evidence: mapAll(f.Evidence, func(e finding.Evidence) *cloudreportv1.Finding_Evidence {
			return cloudreportv1.Finding_Evidence_builder{Source: e.Source, Summary: e.Summary, Url: e.URL}.Build()
		}),
	}
	switch s := f.Subject; {
	case s.Package != nil:
		p := s.Package
		b.Package = cloudreportv1.Finding_PackageSubject_builder{
			Package: cloudreportv1.PackageIdentity_builder{
				Purl: p.PURL, Ecosystem: p.Ecosystem.Proto(), Name: p.Name, Version: p.Version,
				RawName: p.RawName, RawVersion: p.RawVersion,
			}.Build(),
			Relation: relation(p.Direct), ManifestPath: p.ManifestPath,
		}.Build()
	case s.File != nil:
		b.File = cloudreportv1.Finding_FileSubject_builder{Path: s.File.Path, Element: s.File.Element}.Build()
	case s.Manifest != nil:
		b.Manifest = cloudreportv1.Finding_ManifestSubject_builder{Path: s.Manifest.Path, Ecosystem: s.Manifest.Ecosystem.Proto()}.Build()
	case s.Application != nil:
		b.Application = cloudreportv1.Finding_ApplicationSubject_builder{Root: s.Application.Root, SignatureId: s.Application.SignatureID}.Build()
	}
	if l := f.Locus; l != nil {
		b.Locus = cloudreportv1.Finding_Locus_builder{
			Path: l.Path, StartLine: uint32(l.StartLine), EndLine: uint32(l.EndLine), Snippet: l.Snippet,
		}.Build()
	}
	if r := f.Remediation; r != nil {
		b.Remediation = cloudreportv1.Finding_Remediation_builder{
			Summary: r.Summary, FixedVersion: r.FixedVersion, Command: r.Command, WaitUntil: timestamp(r.WaitUntil),
		}.Build()
	}
	if s := f.Suppression; s != nil {
		b.Suppression = cloudreportv1.Finding_Suppression_builder{Reason: s.Reason, Expires: timestamp(s.Expires), Rule: s.Rule}.Build()
	}
	if g := f.Gate; g != nil {
		b.Gate = cloudreportv1.Finding_GateRecord_builder{
			Action: gateActions[g.Action], Rules: g.Rules, Broken: g.Broken, FailOn: g.FailOn, Help: g.Help, Link: g.Link,
		}.Build()
	}
	if a := f.Attack; a != nil {
		b.Attack = cloudreportv1.Finding_Attack_builder{Technique: a.Technique, Mitre: a.MITRE}.Build()
	}
	if r := f.Reach; r != nil {
		b.Reach = reachOf(r)
	}
	if c := f.Crypto; c != nil {
		b.Crypto = cloudreportv1.Finding_Crypto_builder{
			Algorithm: algorithm(c.Algorithm, c.Parameter, c.KeyBits, c.Hash, c.Mode, c.Padding, c.Operation),
			Status:    cryptoStatuses[c.Status], Rule: c.Rule, Profile: c.Profile,
			DeprecatedAfter: uint32(c.DeprecatedAfter), DisallowedAfter: uint32(c.DisallowedAfter), Use: cryptoUses[c.Use],
		}.Build()
	}
	return b.Build()
}

func reachOf(r *finding.Reach) *cloudreportv1.Finding_Reach {
	b := cloudreportv1.Finding_Reach_builder{
		Level: reachLevelsOfFinding[r.Level], Cause: string(r.Cause), Confidence: confidences[string(r.Confidence)],
		Via: r.Via, TestOnly: r.TestOnly, FixSites: r.FixSites, Path: mapAll(r.Path, pathHop),
		Imports:   mapAll(r.Imports, func(s model.ImportSite) *cloudreportv1.SourceLocation { return location(s.File, s.Line, 0) }),
		ViaLength: uint32(len(r.Via)), ImportCount: uint32(len(r.Imports)), FixSiteCount: uint32(len(r.FixSites)),
		PathLength: uint32(len(r.Path)),
	}
	if s := r.Symbols; s != nil {
		b.Symbols = symbolData(s.Record, s.Coverage, s.Source, s.License)
	}
	return b.Build()
}
