package report

import (
	"maps"
	"slices"

	controltowerv1pb "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/ci"
	"github.com/safedep/vet/v2/internal/plugins/sources/git"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

// contractMajor and contractMinor are the version of the cloud report
// contract that vet writes.
const (
	contractMajor = 1
	contractMinor = 0
)

// maxEntryPoints is the number of entry points in one EntryPoints record.
const maxEntryPoints = 250

func header(h *report.Header) *cloudreportv1.CloudReportHeader {
	s := h.Scan
	b := cloudreportv1.CloudReportHeader_builder{
		ContractVersion:  cloudreportv1.ContractVersion_builder{Major: contractMajor, Minor: contractMinor}.Build(),
		Tool:             cloudreportv1.CloudReportHeader_Tool_builder{Name: h.Tool.Name, Version: h.Tool.Version}.Build(),
		ScanId:           s.ID,
		ScanKind:         scanKinds[s.Kind],
		ScanMode:         scanModes[s.Mode],
		Target:           git.Redact(s.Target),
		TargetKey:        git.Redact(s.TargetKey),
		Continued:        s.Continued,
		Reach:            reach(s.Reach),
		Preset:           s.Preset,
		SkippedEnrichers: slices.Clone(s.Skipped),
		BaseRef:          s.BaseRef,
		GitRef:           s.GitRef,
		GitSha:           s.GitSHA,
		OriginUrl:        s.OriginURL,
		RepoPath:         s.RepoPath,
		StartedAt:        timestamppb.New(s.StartedAt),
	}
	if s.Crypto != nil {
		b.Crypto = cloudreportv1.CryptoInfo_builder{Profile: s.Crypto.Profile, RulesVersion: uint32(s.Crypto.RulesVersion)}.Build()
	}
	if s.CI != nil {
		b.CiPlatform = ciPlatforms[ci.Platform(s.CI.Platform)]
		b.CiRunUrl = s.CI.RunURL
		b.PullRequestNumber = uint32(s.CI.PullRequest)
	}
	return b.Build()
}

var (
	scanKinds = map[report.ScanKind]cloudreportv1.ScanKind{
		report.ScanKindScan:     cloudreportv1.ScanKind_SCAN_KIND_SCAN,
		report.ScanKindEndpoint: cloudreportv1.ScanKind_SCAN_KIND_ENDPOINT,
	}
	scanModes = map[report.ScanMode]cloudreportv1.ScanMode{
		report.ScanModeFull:  cloudreportv1.ScanMode_SCAN_MODE_FULL,
		report.ScanModeDelta: cloudreportv1.ScanMode_SCAN_MODE_DELTA,
	}
	// ciPlatforms maps a CI platform of internal/ci to the contract. SafeDep
	// Cloud names a scan with a CI platform a push scan.
	ciPlatforms = map[ci.Platform]controltowerv1pb.EndpointCIProvider{
		ci.PlatformGitHub: controltowerv1pb.EndpointCIProvider_ENDPOINT_CI_PROVIDER_GITHUB_ACTIONS,
	}
	reachLevels = map[report.ReachLevel]cloudreportv1.ReachInfo_Level{
		report.ReachOff:      cloudreportv1.ReachInfo_LEVEL_OFF,
		report.ReachImport:   cloudreportv1.ReachInfo_LEVEL_IMPORT,
		report.ReachFunction: cloudreportv1.ReachInfo_LEVEL_FUNCTION,
	}
	reachStatuses = map[report.ReachStatus]cloudreportv1.ReachInfo_Status{
		report.ReachComputed:    cloudreportv1.ReachInfo_STATUS_COMPUTED,
		report.ReachNotComputed: cloudreportv1.ReachInfo_STATUS_OFF,
		report.ReachNoSource:    cloudreportv1.ReachInfo_STATUS_NO_SOURCE,
		report.ReachUnavailable: cloudreportv1.ReachInfo_STATUS_UNAVAILABLE,
		report.ReachFailed:      cloudreportv1.ReachInfo_STATUS_FAILED,
	}
	changes = map[model.Change]cloudreportv1.Change{
		model.ChangeAdded:      cloudreportv1.Change_CHANGE_ADDED,
		model.ChangeUpgraded:   cloudreportv1.Change_CHANGE_UPGRADED,
		model.ChangeDowngraded: cloudreportv1.Change_CHANGE_DOWNGRADED,
		model.ChangeModified:   cloudreportv1.Change_CHANGE_MODIFIED,
		model.ChangeRemoved:    cloudreportv1.Change_CHANGE_REMOVED,
		model.ChangeUnchanged:  cloudreportv1.Change_CHANGE_UNCHANGED,
	}
	diagnosticLevels = map[report.DiagnosticLevel]cloudreportv1.Diagnostic_Level{
		report.DiagnosticWarning: cloudreportv1.Diagnostic_LEVEL_WARNING,
		report.DiagnosticError:   cloudreportv1.Diagnostic_LEVEL_ERROR,
	}
	gateOutcomes = map[report.GateOutcome]cloudreportv1.Gate_Outcome{
		report.GateNone: cloudreportv1.Gate_OUTCOME_NONE,
		report.GatePass: cloudreportv1.Gate_OUTCOME_PASS,
		report.GateFail: cloudreportv1.Gate_OUTCOME_FAIL,
	}
)

// reach maps the reach of a scan. The entry points go in EntryPoints records.
func reach(r *report.ReachInfo) *cloudreportv1.ReachInfo {
	if r == nil {
		return nil
	}
	b := cloudreportv1.ReachInfo_builder{
		Level: reachLevels[r.Level], Status: reachStatuses[r.Status], SymbolData: r.SymbolData, Versions: maps.Clone(r.Versions),
	}
	if r.Symbols != nil {
		b.Symbols = cloudreportv1.ReachInfo_SymbolBundle_builder{Id: r.Symbols.ID, Records: uint32(r.Symbols.Records)}.Build()
		if !r.Symbols.SignedAt.IsZero() {
			b.Symbols.SetSignedAt(timestamppb.New(r.Symbols.SignedAt))
		}
	}
	if r.Roots != nil {
		mode := cloudreportv1.ReachInfo_Roots_MODE_ENTRY_POINTS
		if r.Roots.Fallback {
			mode = cloudreportv1.ReachInfo_Roots_MODE_FALLBACK
		}
		b.Roots = cloudreportv1.ReachInfo_Roots_builder{Mode: mode, Total: uint32(r.Roots.Total)}.Build()
	}
	if r.Sources != nil {
		b.Sources = cloudreportv1.ReachInfo_Sources_builder{Found: uint32(r.Sources.Found), Missing: uint32(r.Sources.Missing)}.Build()
	}
	return b.Build()
}

// runRecords returns the records that describe the run: the title of each
// control, then the entry points of the call graph search.
func runRecords(h *report.Header) []*cloudreportv1.CloudReportRecord {
	var out []*cloudreportv1.CloudReportRecord
	for _, c := range h.Controls {
		out = append(out, cloudreportv1.CloudReportRecord_builder{
			ControlName: cloudreportv1.ControlName_builder{Id: c.ID, Title: c.Title}.Build(),
		}.Build())
	}
	if r := h.Scan.Reach; r != nil && r.Roots != nil {
		for chunk := range slices.Chunk(r.Roots.List, maxEntryPoints) {
			list := make([]*cloudreportv1.EntryPoint, 0, len(chunk))
			for _, e := range chunk {
				ep := cloudreportv1.EntryPoint_builder{Function: e.Function, Kind: e.Kind, Rule: e.Rule}
				if e.File != "" {
					ep.Location = cloudreportv1.SourceLocation_builder{File: e.File, Line: uint32(e.Line)}.Build()
				}
				list = append(list, ep.Build())
			}
			out = append(out, cloudreportv1.CloudReportRecord_builder{
				EntryPoints: cloudreportv1.EntryPoints_builder{List: list}.Build(),
			}.Build())
		}
	}
	return out
}

func diagnostic(d *report.Diagnostic) *cloudreportv1.Diagnostic {
	return cloudreportv1.Diagnostic_builder{
		Level: diagnosticLevels[d.Level], Code: d.Code, Component: d.Component, Message: d.Message,
		Count: uint32(d.Count), Change: changes[d.Change],
	}.Build()
}

// trailer maps the summary and the gate. The frame writer sets the record
// count and the content digest. The gate holds no finding ids: each finding
// marks its own gate action.
func trailer(t *report.Trailer) *cloudreportv1.CloudReportTrailer {
	s := t.Summary
	byFamily := make(map[string]uint32, len(s.ByFamily))
	for f, n := range s.ByFamily {
		byFamily[string(f)] = uint32(n)
	}
	return cloudreportv1.CloudReportTrailer_builder{
		Summary: cloudreportv1.CloudReportTrailer_Summary_builder{
			Manifests: uint32(s.Manifests), Packages: uint32(s.Packages), Inventory: uint32(s.Inventory),
			Capabilities: uint32(s.Capabilities), Findings: uint32(s.Findings), Suppressed: uint32(s.Suppressed),
			Diagnostics: uint32(s.Diagnostics),
			BySeverity: cloudreportv1.CloudReportTrailer_Summary_SeverityCounts_builder{
				Critical: uint32(s.BySeverity[finding.SeverityCritical]), High: uint32(s.BySeverity[finding.SeverityHigh]),
				Medium: uint32(s.BySeverity[finding.SeverityMedium]), Low: uint32(s.BySeverity[finding.SeverityLow]),
				Info: uint32(s.BySeverity[finding.SeverityInfo]),
			}.Build(),
			ByFamily: byFamily,
		}.Build(),
		Gate: cloudreportv1.Gate_builder{
			Outcome: gateOutcomes[t.Gate.Outcome], FailOn: string(t.Gate.FailOn), Policy: t.Gate.Policy,
			Rules: slices.Clone(t.Gate.Rules), PolicyChanged: t.Gate.PolicyChanged,
			FailedFindingCount: uint32(len(t.Gate.FindingIDs)), RuleCount: uint32(len(t.Gate.Rules)),
		}.Build(),
		FinishedAt: timestamppb.New(t.FinishedAt),
	}.Build()
}
