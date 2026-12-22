package report

import (
	"slices"
	"time"

	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
	vulnerabilityv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vulnerability/v1"
	"github.com/safedep/dry/log"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/safedep/vet/v2/internal/plugins/sources/git"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

// The record caps of the lists of a package that grow with the scan. A
// longer list takes more records.
const (
	maxManifestIDs     = 2000
	maxUses            = 400
	maxVulnerabilities = 20
)

var (
	manifestKinds = map[model.ManifestKind]cloudreportv1.Manifest_Kind{
		model.ManifestKindLockfile:    cloudreportv1.Manifest_KIND_LOCKFILE,
		model.ManifestKindManifest:    cloudreportv1.Manifest_KIND_MANIFEST,
		model.ManifestKindWorkflow:    cloudreportv1.Manifest_KIND_WORKFLOW,
		model.ManifestKindSBOM:        cloudreportv1.Manifest_KIND_SBOM,
		model.ManifestKindImage:       cloudreportv1.Manifest_KIND_IMAGE,
		model.ManifestKindPURL:        cloudreportv1.Manifest_KIND_PURL,
		model.ManifestKindEndpoint:    cloudreportv1.Manifest_KIND_ENDPOINT,
		model.ManifestKindAgentConfig: cloudreportv1.Manifest_KIND_AGENT_CONFIG,
		model.ManifestKindFile:        cloudreportv1.Manifest_KIND_FILE,
		model.ManifestKindModel:       cloudreportv1.Manifest_KIND_MODEL,
		model.ManifestKindInstalled:   cloudreportv1.Manifest_KIND_INSTALLED,
	}
	risks = map[string]vulnerabilityv1.Severity_Risk{
		"critical": vulnerabilityv1.Severity_RISK_CRITICAL,
		"high":     vulnerabilityv1.Severity_RISK_HIGH,
		"medium":   vulnerabilityv1.Severity_RISK_MEDIUM,
		"low":      vulnerabilityv1.Severity_RISK_LOW,
	}
	functionStatuses = map[string]cloudreportv1.PackageSymbolRecord_FunctionReach_Status{
		model.FunctionCalled:   cloudreportv1.PackageSymbolRecord_FunctionReach_STATUS_CALLED,
		model.FunctionNotFound: cloudreportv1.PackageSymbolRecord_FunctionReach_STATUS_NOT_FOUND,
	}
	coverages = map[string]cloudreportv1.SymbolData_Coverage{
		model.CoverageExact: cloudreportv1.SymbolData_COVERAGE_EXACT,
		"broad":             cloudreportv1.SymbolData_COVERAGE_BROAD,
	}
)

func manifest(m *model.Manifest) *cloudreportv1.CloudReportRecord {
	return cloudreportv1.CloudReportRecord_builder{Manifest: cloudreportv1.Manifest_builder{
		Id: m.ID, Path: m.Path, Ecosystem: m.Ecosystem.Proto(), Kind: manifestKinds[m.Kind],
		Change: changes[m.Change], LockfileOnly: m.LockfileOnly, Extractor: m.Extractor,
	}.Build()}.Build()
}

// packageRecords maps a package entry to its Package record, then the
// records that hold its lists: its uses, the advisories of its insight and
// of its previous insight, and its symbol records. They follow the Package
// record, as the contract orders them.
func packageRecords(e *report.PackageEntry) []*cloudreportv1.CloudReportRecord {
	// A package with a name that has no PURL, such as a name with "//",
	// comes from a manifest. SafeDep Cloud cannot join it, so vet sends
	// the rest of the report without it.
	if e.PURL == "" {
		log.Warnf("cloud report: vet leaves out the package %s, because it has no PURL", e.ID)
		return nil
	}
	out := []*cloudreportv1.CloudReportRecord{cloudreportv1.CloudReportRecord_builder{Package: packageOf(e)}.Build()}
	out = append(out, packageUses(e)...)
	out = append(out, vulnerabilityRecords(e.PURL, e.Insight, cloudreportv1.PackageVulnerabilities_INSIGHT_KIND_CURRENT)...)
	out = append(out, vulnerabilityRecords(e.PURL, e.PreviousInsight, cloudreportv1.PackageVulnerabilities_INSIGHT_KIND_PREVIOUS)...)
	if e.Usage != nil {
		for _, s := range e.Usage.Symbols {
			out = append(out, cloudreportv1.CloudReportRecord_builder{PackageSymbolRecord: symbolRecord(e.PURL, s)}.Build())
		}
	}
	return out
}

// packageOf maps the fields of a package. A lockfile can record a resolved
// URL with the token of a private registry or repository, so vet removes
// the user and the token of each resolved URL before it sends it.
// packageUses maps the manifest ids and the uses of a package to records.
// SafeDep Cloud joins each use with the manifest ids of its own record, so
// a record holds the uses of its ids. The uses are parallel to the ids:
// with uses, a record holds 400 ids and their uses. With no uses, it holds
// 2,000 ids.
func packageUses(e *report.PackageEntry) []*cloudreportv1.CloudReportRecord {
	record := func(ids []string, uses []report.PackageUse) *cloudreportv1.CloudReportRecord {
		return cloudreportv1.CloudReportRecord_builder{PackageUses: cloudreportv1.PackageUses_builder{
			Purl: e.PURL, ManifestIds: ids, Uses: mapAll(uses, packageUse),
		}.Build()}.Build()
	}
	var out []*cloudreportv1.CloudReportRecord
	if len(e.Uses) == 0 {
		for ids := range slices.Chunk(e.ManifestIDs, maxManifestIDs) {
			out = append(out, record(ids, nil))
		}
		return out
	}
	for uses := range slices.Chunk(e.Uses, maxUses) {
		ids := make([]string, len(uses))
		for i, u := range uses {
			ids[i] = u.ManifestID
		}
		out = append(out, record(ids, uses))
	}
	return out
}

func packageOf(e *report.PackageEntry) *cloudreportv1.Package {
	b := cloudreportv1.Package_builder{
		Id:       identity(e.ID),
		Relation: relation(e.Direct), DependencyGroup: dependencyGroup(e.Dev), Change: changes[e.Change],
		PreviousVersion: e.PreviousVersion, PreviousResolved: git.Redact(e.PreviousResolved), PreviousIntegrity: e.PreviousIntegrity,
		Line: uint32(e.Line), Resolved: git.Redact(e.Resolved), Integrity: e.Integrity, Local: e.Local, Replaces: e.Replaces,
		Insight: insight(e.PURL, e.Insight), Malware: malware(e.Malware), Usage: usage(e.Usage),
		PreviousInsight: insight(e.PURL, e.PreviousInsight),
		ManifestCount:   uint32(len(e.ManifestIDs)), UseCount: uint32(len(e.Uses)),
	}
	if d := e.Declared; d != nil {
		b.Declared = cloudreportv1.Package_Declaration_builder{Path: d.Path, Line: uint32(d.Line), Field: d.Field, Package: d.Package}.Build()
	}
	if a := e.Action; a != nil {
		reach := cloudreportv1.ActionCommit_REACHABILITY_UNREACHABLE
		if a.Reachable {
			reach = cloudreportv1.ActionCommit_REACHABILITY_REACHABLE
		}
		b.Action = cloudreportv1.ActionCommit_builder{Reachability: reach, Tags: a.Tags, Ref: a.Ref}.Build()
	}
	return b.Build()
}

func identity(id model.PackageVersion) *cloudreportv1.PackageIdentity {
	return cloudreportv1.PackageIdentity_builder{
		Purl: id.PURL(), Ecosystem: id.Ecosystem().Proto(), Name: id.Name(), Version: id.Version(),
		RawName: id.RawName(), RawVersion: id.RawVersion(),
	}.Build()
}

func packageUse(u report.PackageUse) *cloudreportv1.Package_Use {
	return cloudreportv1.Package_Use_builder{
		ManifestId: u.ManifestID, Relation: relation(u.Direct), DependencyGroup: dependencyGroup(u.Dev),
		Change: changes[u.Change], PreviousVersion: u.PreviousVersion, Resolved: git.Redact(u.Resolved),
	}.Build()
}

func relation(direct bool) cloudreportv1.Relation {
	if direct {
		return cloudreportv1.Relation_RELATION_DIRECT
	}
	return cloudreportv1.Relation_RELATION_TRANSITIVE
}

func dependencyGroup(dev bool) cloudreportv1.DependencyGroup {
	if dev {
		return cloudreportv1.DependencyGroup_DEPENDENCY_GROUP_DEVELOPMENT
	}
	return cloudreportv1.DependencyGroup_DEPENDENCY_GROUP_PRODUCTION
}

func insight(purl string, in *model.Insight) *cloudreportv1.Insight {
	if in == nil {
		return nil
	}
	b := cloudreportv1.Insight_builder{
		Licenses: in.Licenses, PublishedAt: timestamp(in.PublishedAt), SourceRepo: in.SourceRepo,
		Downloads: in.Downloads, LatestVersion: in.LatestVersion, FirstPublishedAt: timestamp(in.FirstPublishedAt),
		Stars: in.Stars, VulnerabilityCount: uint32(len(in.Vulnerabilities)),
	}
	if in.Deprecated {
		b.Deprecation = cloudreportv1.Insight_DEPRECATION_DEPRECATED
	}
	if in.Provenance {
		b.Provenance = cloudreportv1.Insight_PROVENANCE_PRESENT
	}
	if sc := in.Scorecard; sc != nil {
		if inRange(sc.Score) {
			b.Scorecard = cloudreportv1.Scorecard_builder{Score: sc.Score, Checks: sc.Checks}.Build()
		} else {
			log.Warnf("cloud report: vet leaves out the scorecard of %s, because its score %v is not from 0 to 10", purl, sc.Score)
		}
	}
	return b.Build()
}

// vulnerabilityRecords maps the advisories of an insight to records of at
// most 20 advisories.
func vulnerabilityRecords(purl string, in *model.Insight, kind cloudreportv1.PackageVulnerabilities_InsightKind) []*cloudreportv1.CloudReportRecord {
	if in == nil {
		return nil
	}
	var out []*cloudreportv1.CloudReportRecord
	for vs := range slices.Chunk(advisories(purl, in.Vulnerabilities), maxVulnerabilities) {
		out = append(out, cloudreportv1.CloudReportRecord_builder{PackageVulnerabilities: cloudreportv1.PackageVulnerabilities_builder{
			Purl: purl, Insight: kind, Vulnerabilities: mapAll(vs, vulnerability),
		}.Build()}.Build())
	}
	return out
}

// advisories returns the advisories that SafeDep Cloud takes. An advisory
// comes from a database outside vet. vet leaves out an advisory with no id,
// and a CVSS score that is not from 0 to 10.
func advisories(purl string, vs []model.Vulnerability) []model.Vulnerability {
	out := make([]model.Vulnerability, 0, len(vs))
	for _, v := range vs {
		if v.ID == "" {
			log.Warnf("cloud report: vet leaves out an advisory of %s, because it has no id", purl)
			continue
		}
		if !inRange(v.CVSS) {
			log.Warnf("cloud report: vet leaves out the CVSS score %v of %s on %s, because it is not from 0 to 10", v.CVSS, v.ID, purl)
			v.CVSS = 0
		}
		out = append(out, v)
	}
	return out
}

// inRange reports a score from 0 to 10. NaN is not in the range.
func inRange(score float64) bool { return score >= 0 && score <= 10 }

func vulnerability(v model.Vulnerability) *cloudreportv1.Vulnerability {
	return cloudreportv1.Vulnerability_builder{
		Id: v.ID, Aliases: v.Aliases, Summary: v.Summary, Risk: risks[v.Severity], Cvss: v.CVSS, FixedVersions: v.Fixed,
	}.Build()
}

func malware(m *model.MalwareAnalysis) *cloudreportv1.MalwareAnalysis {
	if m == nil {
		return nil
	}
	verdict := cloudreportv1.MalwareAnalysis_VERDICT_BENIGN
	if m.Malicious {
		verdict = cloudreportv1.MalwareAnalysis_VERDICT_MALICIOUS
	}
	verification := cloudreportv1.MalwareAnalysis_VERIFICATION_UNVERIFIED
	if m.Verified {
		verification = cloudreportv1.MalwareAnalysis_VERIFICATION_VERIFIED
	}
	return cloudreportv1.MalwareAnalysis_builder{
		Verdict: verdict, Verification: verification, Confidence: confidences[m.Confidence],
		Summary: m.Summary, ReportUrl: m.ReportURL, AnalysisId: m.AnalysisID,
	}.Build()
}

func usage(u *model.Usage) *cloudreportv1.Usage {
	if u == nil {
		return nil
	}
	var limits []cloudreportv1.Usage_AnalysisLimit
	for _, l := range []struct {
		on    bool
		limit cloudreportv1.Usage_AnalysisLimit
	}{
		{u.Incomplete, cloudreportv1.Usage_ANALYSIS_LIMIT_TIME_BUDGET},
		{u.UnreadFiles, cloudreportv1.Usage_ANALYSIS_LIMIT_UNREAD_FILES},
		{u.NoSourceFiles, cloudreportv1.Usage_ANALYSIS_LIMIT_NO_SOURCE_FILES},
	} {
		if l.on {
			limits = append(limits, l.limit)
		}
	}
	return cloudreportv1.Usage_builder{
		Imported: u.Imported, Files: u.Files, TestOnly: u.TestOnly, Limits: limits, DynamicImport: u.DynamicImport,
		Imports: mapAll(u.Imports, func(s model.ImportSite) *cloudreportv1.SourceLocation { return location(s.File, s.Line, 0) }),
		Calls: mapAll(u.Calls, func(c model.CallSite) *cloudreportv1.Usage_CallSite {
			return cloudreportv1.Usage_CallSite_builder{Location: location(c.File, c.Line, 0), Callee: c.Callee}.Build()
		}),
		Dynamic: mapAll(u.Dynamic, func(d model.DynamicSite) *cloudreportv1.Usage_DynamicSite {
			return cloudreportv1.Usage_DynamicSite_builder{Location: location(d.File, d.Line, 0), Kind: d.Kind}.Build()
		}),
		FileCount: uint32(len(u.Files)), CallCount: uint32(len(u.Calls)), DynamicCount: uint32(len(u.Dynamic)),
		SymbolRecordCount: uint32(len(u.Symbols)),
	}.Build()
}

func symbolRecord(purl string, s model.SymbolRecord) *cloudreportv1.PackageSymbolRecord {
	verification := cloudreportv1.PackageSymbolRecord_VERIFICATION_UNVERIFIED
	if s.Verified {
		verification = cloudreportv1.PackageSymbolRecord_VERIFICATION_VERIFIED
	}
	b := cloudreportv1.PackageSymbolRecord_builder{
		Purl: purl, Advisory: s.Advisory, Verification: verification,
		Data:     symbolData(s.Record, s.Coverage, s.Source, s.License),
		FixSites: s.FixSites, FixSiteCount: uint32(len(s.FixSites)), Keys: s.Keys, KeyCount: uint32(len(s.Keys)),
	}
	if r := s.Reach; r != nil {
		b.Reach = cloudreportv1.PackageSymbolRecord_FunctionReach_builder{
			Status: functionStatuses[r.Status], Cause: r.Cause, Path: mapAll(r.Path, pathHop), TestOnly: r.TestOnly,
			PathLength: uint32(len(r.Path)),
		}.Build()
	}
	return b.Build()
}

func symbolData(record, coverage, source, license string) *cloudreportv1.SymbolData {
	return cloudreportv1.SymbolData_builder{Record: record, Coverage: coverages[coverage], Source: source, License: license}.Build()
}

func pathHop(h model.PathHop) *cloudreportv1.PathHop {
	return cloudreportv1.PathHop_builder{
		Function: h.Function, Location: location(h.File, h.Line, 0), Root: h.Root, Edge: h.Edge,
		Confidence: confidences[h.Confidence],
	}.Build()
}

// location returns the source location of a file, or nil with no file.
func location(file string, line, column int) *cloudreportv1.SourceLocation {
	if file == "" {
		return nil
	}
	return cloudreportv1.SourceLocation_builder{File: file, Line: uint32(line), Column: uint32(column)}.Build()
}

func timestamp(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

func mapAll[T, U any](s []T, f func(T) U) []U {
	if len(s) == 0 {
		return nil
	}
	out := make([]U, len(s))
	for i, v := range s {
		out[i] = f(v)
	}
	return out
}
