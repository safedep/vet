package report

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/golden"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin/plugintest"
	"github.com/safedep/vet/v2/report"
)

// sampleReport is the sample report with a header that names each field
// that the cloud report header carries, and with a record of each kind that
// the cloud report holds: advisories of the insight and of the previous
// insight, a package in two manifests with a use for each, a GitHub Actions
// commit, a symbol record, crypto assets, an inventory item with each
// detail, and findings with a reach, a gate record, a wait and an
// application subject. The vulnerability and the malware finding name a
// package of the report, so SafeDep Cloud links them.
func sampleReport() *plugintest.MemState {
	r := plugintest.SampleReport()
	m := r.ManifestList[0]
	evil := m.Packages[0]
	evil.Change, evil.PreviousVersion = model.ChangeUpgraded, "1.4.0"
	evil.Resolved = "https://registry.npmjs.org/evil-colors/-/evil-colors-1.4.1.tgz"
	evil.PreviousInsight = &model.Insight{Vulnerabilities: []model.Vulnerability{{
		ID: "GHSA-prev-0000-0001", Summary: "Regular expression denial of service", Severity: "medium", CVSS: 5.3,
	}}}
	published := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	evil.Insight = &model.Insight{
		Licenses: []string{"MIT"}, PublishedAt: &published, SourceRepo: "github.com/evil/colors",
		Scorecard: &model.Scorecard{Score: 3.2, Checks: map[string]float64{"Maintained": 0}},
		Downloads: 1200, Stars: 3, LatestVersion: "1.4.2", Deprecated: true,
		Vulnerabilities: []model.Vulnerability{{
			ID: "GHSA-xxxx-yyyy-zzzz", Aliases: []string{"CVE-2026-0001"}, Summary: "Prototype pollution",
			Severity: "high", CVSS: 7.5, Fixed: []string{"1.4.2"},
		}},
	}
	evil.Malware = r.FindingList[0].Malware
	evil.Declared = &model.Declaration{Path: "package.json", Line: 5, Field: "dependencies", Package: "evil-colors"}
	evil.Usage = &model.Usage{
		Imported: true, Files: []string{"src/index.js"}, Imports: []model.ImportSite{{File: "src/index.js", Line: 1}},
		Calls: []model.CallSite{{File: "src/index.js", Line: 9, Callee: "colors.red"}}, Incomplete: true,
		Dynamic: []model.DynamicSite{{File: "src/plugins.js", Line: 4, Kind: "require"}},
		Symbols: []model.SymbolRecord{{
			Advisory: "GHSA-xxxx-yyyy-zzzz", Record: "sym-1", Coverage: model.CoverageExact, Verified: true,
			FixSites: []string{"lib/merge.js//merge"},
			Reach: &model.FunctionReach{Status: model.FunctionCalled, Path: []model.PathHop{
				{Function: "src/index.js//main", File: "src/index.js", Line: 9, Confidence: model.HopHigh},
			}},
		}},
	}
	vuln := finding.ForPackage(finding.Meta{
		ControlID: "vulnerability", Family: finding.FamilyVulnerability, Severity: finding.SeverityHigh,
		Confidence: finding.ConfidenceHigh, Title: "GHSA-xxxx-yyyy-zzzz in evil-colors",
	}, m.Path, evil, finding.Key{Discriminator: "GHSA-xxxx-yyyy-zzzz"})
	vuln.Advisory = "GHSA-xxxx-yyyy-zzzz"
	vuln.Reach = &finding.Reach{
		Level: finding.ReachCalled, Confidence: finding.ConfidenceHigh, Via: []string{"pkg:npm/evil-colors@1.4.1"},
		Path: evil.Usage.Symbols[0].Reach.Path,
	}
	vuln.Gate = &finding.GateRecord{Action: finding.GateActionFail, Rules: []string{"no-high"}, FailOn: "high"}
	md5 := r.CapabilityList[0]
	md5.CryptoAssets = []report.CryptoAsset{{
		Algorithm: "MD5", Operation: "hash", Library: "stdlib", Status: finding.CryptoBroken, Rule: "classical/md5",
		Occurrences: []report.CryptoOccurrence{{Occurrence: md5.Occurrences[0], Function: "key", NotSecurity: true}},
	}, {
		Algorithm: "RSA", Parameter: "2048", KeyBits: 2048, Operation: "wrap", Root: true, Library: "cryptography 43.0.1",
		Status: finding.CryptoQuantumVulnerable, Rule: "nist/rsa-2048", DeprecatedAfter: 2030, DisallowedAfter: 2035,
		Occurrences: []report.CryptoOccurrence{{Occurrence: md5.Occurrences[0], Function: "make_ca", Test: true}},
	}}
	wait := time.Date(2026, 1, 9, 0, 0, 0, 0, time.UTC)
	r.FindingList[2].Remediation = &finding.Remediation{Summary: "Wait for the cooldown to end.", WaitUntil: &wait}
	ai := finding.ForApplication(finding.Meta{
		ControlID: "ai-bom", Family: finding.FamilyReputation, Severity: finding.SeverityInfo,
		Title: "The change adds a use of OpenAI SDK Chat Completions",
	}, ".", "openai.client")
	enabled := true
	r.InventoryList[0] = &report.InventoryItem{
		Kind: report.InventoryMCPServer, Name: "filesystem", Version: "0.6.2", Path: ".mcp.json", Client: "claude-code",
		Scope: "project", Type: report.InventoryTypeMCPServer, Identity: "mcp-filesystem-1", Source: "src-1",
		User: &report.InventoryUser{Name: "dev", UID: "1000"}, Enabled: &enabled,
		MCPServer: &report.InventoryMCP{
			Transport: "stdio", Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-filesystem", "/work"},
			EnvNames: []string{"FS_ROOT"}, AllowedTools: []string{"read_file"},
		},
		Details: map[string]string{"config_version": "2"},
	}
	weak := finding.ForFile(finding.Meta{
		ControlID: "crypto-broken", Family: finding.FamilyCrypto, Severity: finding.SeverityLow,
		Confidence: finding.ConfidenceMedium, Title: "MD5 (hash) is broken",
	}, finding.Locus{Path: "src/cache.py", StartLine: 3, EndLine: 3}, finding.Key{})
	weak.Crypto = &finding.Crypto{Algorithm: "MD5", Operation: "hash", Status: finding.CryptoBroken, Rule: "classical/md5", Use: "security"}
	r.FindingList = append(r.FindingList, &vuln, &weak, &ai)
	nested := *evil
	nested.Direct, nested.Dev, nested.Change, nested.PreviousVersion = false, true, model.ChangeNone, ""
	r.ManifestList = append(r.ManifestList, &model.Manifest{
		ID: "m-2", Path: "apps/web/package-lock.json", Ecosystem: model.EcosystemNpm, Kind: model.ManifestKindLockfile,
		Packages: []*model.Package{&nested},
	}, &model.Manifest{
		ID: "m-3", Path: ".github/workflows/ci.yml", Ecosystem: model.EcosystemGitHubActions, Kind: model.ManifestKindWorkflow,
		Packages: []*model.Package{{
			ID:     model.MustPackageVersion(model.EcosystemGitHubActions, "actions/checkout", "11bd71901bbe5b1630ceea73d27597364c9af683"),
			Direct: true, Line: 12,
			Enrichment: model.Enrichment{Action: &model.ActionCommit{Reachable: true, Tags: []string{"v4.2.2"}, Ref: "v4.2.2"}},
		}},
	})
	h := *r.Header()
	h.Scan = report.ScanInfo{
		ID: "3f2a9c1d8e70", Kind: report.ScanKindScan, Mode: report.ScanModeDelta,
		Target: "https://x-access-token:***@github.com/acme/app", TargetKey: "git:github.com/acme/app",
		StartedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Continued: true, BaseRef: "origin/main",
		GitRef: "refs/heads/feature", GitSHA: "0123456789abcdef0123456789abcdef01234567",
		OriginURL: "https://github.com/acme/app", RepoPath: "apps/web",
		CI: &report.CIRun{Platform: "github", RunURL: "https://github.com/acme/app/actions/runs/99", PullRequest: 7},
		Reach: &report.ReachInfo{
			Level: report.ReachFunction, Status: report.ReachComputed, SymbolData: true,
			Symbols: &report.SymbolBundle{ID: "sym-1", SignedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Records: 12},
			Roots: &report.ReachRoots{Total: 2, List: []report.EntryPoint{
				{Function: "cmd/app/main.go//main", Kind: "main", File: "cmd/app/main.go", Line: 3},
				{Function: "api/handler.go//Serve", Kind: "framework", Rule: "net-http"},
			}},
			Sources:  &report.ReachSources{Found: 4, Missing: 1},
			Versions: map[string]string{"codeusage": "3", "reach": "2"},
		},
		Crypto: &report.CryptoInfo{Profile: "nsa-2026-12", RulesVersion: 4}, Preset: "cbom", Skipped: []string{"malysis"},
	}
	r.HeaderValue = &h
	t := *r.Trailer()
	t.Gate = report.Gate{Outcome: report.GateFail, FailOn: "high", Policy: ".github/vet/policy.yml", Rules: []string{"no-malware"}, FindingIDs: []string{"f-1", "f-2"}}
	r.TrailerValue = &t
	return r
}

// decode reads the frames of a cloud report.
func decode(t *testing.T, b []byte) []*cloudreportv1.CloudReportFrame {
	t.Helper()
	var frames []*cloudreportv1.CloudReportFrame
	r := bufio.NewReader(bytes.NewReader(b))
	for {
		f := &cloudreportv1.CloudReportFrame{}
		err := protodelim.UnmarshalFrom(r, f)
		if errors.Is(err, io.EOF) {
			return frames
		}
		require.NoError(t, err)
		frames = append(frames, f)
	}
}

// TestEncode holds the frames that SafeDep Cloud imports for the header,
// the records that describe the run and the trailer, field by field.
func TestEncode(t *testing.T) {
	var b bytes.Buffer
	h, err := encode(context.Background(), sampleReport(), &b)
	require.NoError(t, err)

	frames := decode(t, b.Bytes())
	require.NotEmpty(t, frames)
	assert.True(t, frames[0].HasHeader())
	assert.Equal(t, h.GetScanId(), frames[0].GetHeader().GetScanId(), "the upload sends the header of the stream")
	assert.Equal(t, "https://github.com/acme/app", frames[0].GetHeader().GetTarget(), "the target holds no token")
	last := frames[len(frames)-1].GetTrailer()
	assert.Equal(t, uint64(len(frames)-2), last.GetRecordCount(), "the record count counts the record frames only")

	var got []any
	for _, f := range frames {
		j, err := protojson.Marshal(f)
		require.NoError(t, err)
		var v any
		require.NoError(t, json.Unmarshal(j, &v))
		got = append(got, v)
	}
	golden.AssertJSON(t, filepath.Join("testdata", "frames.golden"), got)
}

// TestEncodeIsStable holds that one scan gives the same bytes, so a scan
// with the same records gives the same content digest.
func TestEncodeIsStable(t *testing.T) {
	var a, b bytes.Buffer
	_, err := encode(context.Background(), sampleReport(), &a)
	require.NoError(t, err)
	_, err = encode(context.Background(), sampleReport(), &b)
	require.NoError(t, err)
	assert.Equal(t, a.Bytes(), b.Bytes())
}

// TestEncodeSplitsTheEntryPoints holds that a long list of entry points
// takes more records, because one record holds at most 250 of them.
func TestEncodeSplitsTheEntryPoints(t *testing.T) {
	r := sampleReport()
	r.HeaderValue.Scan.Reach.Roots.List = make([]report.EntryPoint, 251)
	for i := range r.HeaderValue.Scan.Reach.Roots.List {
		r.HeaderValue.Scan.Reach.Roots.List[i] = report.EntryPoint{Function: "f", Kind: "main"}
	}
	var b bytes.Buffer
	_, err := encode(context.Background(), r, &b)
	require.NoError(t, err)

	var sizes []int
	for _, f := range decode(t, b.Bytes()) {
		if f.GetRecord().HasEntryPoints() {
			sizes = append(sizes, len(f.GetRecord().GetEntryPoints().GetList()))
		}
	}
	assert.Equal(t, []int{250, 1}, sizes)
}

// TestEncodeRefusesAFrameThatBreaksTheContract holds that vet sends nothing
// that SafeDep Cloud would refuse, such as a scan id that is not 12 hex
// characters.
func TestEncodeRefusesAFrameThatBreaksTheContract(t *testing.T) {
	r := sampleReport()
	r.HeaderValue.Scan.ID = "not-a-scan-id"
	_, err := encode(context.Background(), r, io.Discard)
	assert.ErrorContains(t, err, "breaks the rules of the contract")
}

// TestEncodeCutsAValueOverItsBound holds that a long value never stops the
// report. vet sends its first part, cut at a whole UTF-8 character, and a
// cut list keeps its count.
func TestEncodeCutsAValueOverItsBound(t *testing.T) {
	r := sampleReport()
	long := strings.Repeat("a", 65535) + "é" + "tail"
	r.DiagnosticList = []*report.Diagnostic{{Level: report.DiagnosticWarning, Code: "x", Message: long}}
	rules := make([]string, 1001)
	for i := range rules {
		rules[i] = "rule"
	}
	longName := strings.Repeat("r", 300)
	rules[0] = longName
	r.TrailerValue.Gate.Rules = rules
	r.HeaderValue.Scan.Preset = longName
	r.HeaderValue.Scan.Skipped = []string{longName}
	r.HeaderValue.Scan.Reach.Versions["reach"] = longName
	longRef := "https://example.com/" + strings.Repeat("r", 3000)
	r.FindingList[0].References = []string{longRef}
	var b bytes.Buffer
	h, err := encode(context.Background(), r, &b)
	require.NoError(t, err)

	frames := decode(t, b.Bytes())
	// The reader refuses an upload whose stream header differs from the
	// header of Begin, so Begin must send the cut header.
	assert.True(t, proto.Equal(h, frames[0].GetHeader()), "encode returns the header that it wrote")
	assert.Len(t, h.GetPreset(), 256)
	// The other sinks of the scan read the same report after this sink.
	assert.Equal(t, longName, r.TrailerValue.Gate.Rules[0], "the cut leaves the vet report whole")
	assert.Equal(t, longName, r.HeaderValue.Scan.Skipped[0], "the cut leaves the vet report whole")
	assert.Equal(t, longName, r.HeaderValue.Scan.Reach.Versions["reach"], "the cut leaves the vet report whole")
	// A saved report gives the same finding to each sink, so the cut of a
	// record must not reach it either.
	assert.Equal(t, longRef, r.FindingList[0].References[0], "the cut leaves the vet report whole")
	var msg string
	for _, f := range frames {
		if f.GetRecord().HasDiagnostic() {
			msg = f.GetRecord().GetDiagnostic().GetMessage()
		}
	}
	assert.Equal(t, strings.Repeat("a", 65535), msg, "the cut drops the character that does not fit whole")
	gate := frames[len(frames)-1].GetTrailer().GetGate()
	assert.Len(t, gate.GetRules(), 1000)
	assert.Equal(t, uint32(1001), gate.GetRuleCount())
}

// TestRecordsSplitALongListAfterItsOwner holds the lists that grow with the
// scan. A longer list takes more records, each record right after its
// owner, and the owner counts all the items. SafeDep Cloud refuses a record
// that does not follow its owner, and it joins a use only with the manifest
// ids of the same record.
func TestRecordsSplitALongListAfterItsOwner(t *testing.T) {
	entry := func(ids, uses int) *report.PackageEntry {
		e := &report.PackageEntry{
			PURL: "pkg:npm/left-pad@1.3.0", ManifestIDs: make([]string, ids), Uses: make([]report.PackageUse, uses),
			Package: model.Package{
				ID:      model.MustPackageVersion(model.EcosystemNpm, "left-pad", "1.3.0"),
				Insight: &model.Insight{Vulnerabilities: make([]model.Vulnerability, 21)},
			},
		}
		for i := range e.ManifestIDs {
			e.ManifestIDs[i] = fmt.Sprintf("m-%d", i)
		}
		for i := range e.Uses {
			e.Uses[i] = report.PackageUse{ManifestID: e.ManifestIDs[i], Direct: i%2 == 0}
		}
		for i := range e.Insight.Vulnerabilities {
			e.Insight.Vulnerabilities[i] = model.Vulnerability{ID: fmt.Sprintf("GHSA-%d", i)}
		}
		return e
	}
	fw := &frameWriter{w: io.Discard}
	cases := []struct {
		name       string
		ids, uses  int
		want       [][2]int
		firstIDs   []string
		useCounted uint32
	}{
		{"ids alone take 2,000 in a record", 2001, 0, [][2]int{{2000, 0}, {1, 0}}, []string{"m-0", "m-2000"}, 0},
		{"ids with uses take 400 in a record", 801, 801, [][2]int{{400, 400}, {400, 400}, {1, 1}}, []string{"m-0", "m-400", "m-800"}, 801},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := records(&report.Record{Kind: report.KindPackage, Package: entry(tc.ids, tc.uses)})
			n := len(tc.want)
			require.Len(t, got, 1+n+2)
			assert.Equal(t, uint32(tc.ids), got[0].GetPackage().GetManifestCount())
			assert.Equal(t, tc.useCounted, got[0].GetPackage().GetUseCount())
			assert.Equal(t, uint32(21), got[0].GetPackage().GetInsight().GetVulnerabilityCount())
			var sizes [][2]int
			var first []string
			for _, rec := range got[1 : 1+n] {
				pu := rec.GetPackageUses()
				sizes = append(sizes, [2]int{len(pu.GetManifestIds()), len(pu.GetUses())})
				first = append(first, pu.GetManifestIds()[0])
				for i, u := range pu.GetUses() {
					assert.Equal(t, pu.GetManifestIds()[i], u.GetManifestId(), "a use belongs to an id of its own record")
				}
			}
			assert.Equal(t, tc.want, sizes)
			assert.Equal(t, tc.firstIDs, first)
			assert.Len(t, got[1+n].GetPackageVulnerabilities().GetVulnerabilities(), 20)
			assert.Equal(t, "GHSA-20", got[2+n].GetPackageVulnerabilities().GetVulnerabilities()[0].GetId())
			for _, rec := range got {
				require.NoError(t, fw.record(rec), "each record passes the rules of the contract")
			}
		})
	}

	calls := make([]report.CryptoOccurrence, 201)
	for i := range calls {
		calls[i] = report.CryptoOccurrence{Occurrence: report.Occurrence{File: "a.py", Line: i + 1}}
	}
	c := &report.Capability{ID: "crypto.md5", CryptoAssets: []report.CryptoAsset{
		{Algorithm: "MD5", Operation: "hash", Occurrences: calls},
		{Algorithm: "SHA1", Operation: "hash"},
	}}
	got := records(&report.Record{Kind: report.KindCapability, Capability: c})
	require.Len(t, got, 4)
	assert.Equal(t, uint32(2), got[0].GetCodeCapability().GetCryptoAssetCount())
	assert.Equal(t, "SHA1", got[3].GetCryptoAsset().GetAlgorithm().GetName(), "an asset with no call has a record")
	assert.Empty(t, got[3].GetCryptoAsset().GetOccurrences())
	assert.Len(t, got[1].GetCryptoAsset().GetOccurrences(), 200)
	assert.Len(t, got[2].GetCryptoAsset().GetOccurrences(), 1)
	assert.Equal(t, uint32(201), got[2].GetCryptoAsset().GetOccurrenceCount())
	assert.Equal(t, got[1].GetCryptoAsset().GetAssetId(), got[2].GetCryptoAsset().GetAssetId(), "the records of one asset join by its id")

	for _, rec := range got {
		require.NoError(t, fw.record(rec), "each record passes the rules of the contract")
	}
}

// TestRecordsKeepNoTokenOfAResolvedURL holds that a lockfile URL of a
// private registry or repository reaches SafeDep Cloud with no user and no
// token. A lockfile can record the token that installed the package.
func TestRecordsKeepNoTokenOfAResolvedURL(t *testing.T) {
	const (
		registry = "https://ci:s3cr3t-token@registry.example.com/left-pad/-/left-pad-1.3.0.tgz" // trufflehog:ignore
		repo     = "git+https://x-access-token:ghp_s3cr3t@github.com/acme/private.git#abc"      // trufflehog:ignore
		relative = "//ci:s3cr3t-token@registry.example.com/left-pad/-/left-pad-1.3.0.tgz"       // trufflehog:ignore
	)
	e := &report.PackageEntry{
		PURL: "pkg:npm/left-pad@1.3.0", ManifestIDs: []string{"m-1", "m-2", "m-3"},
		Uses: []report.PackageUse{
			{ManifestID: "m-1", Resolved: registry}, {ManifestID: "m-2", Resolved: repo}, {ManifestID: "m-3", Resolved: relative},
		},
		Package: model.Package{
			ID:       model.MustPackageVersion(model.EcosystemNpm, "left-pad", "1.3.0"),
			Resolved: registry, PreviousResolved: repo,
		},
	}
	got := records(&report.Record{Kind: report.KindPackage, Package: e})
	require.Len(t, got, 2)
	p, uses := got[0].GetPackage(), got[1].GetPackageUses().GetUses()
	assert.Equal(t, "https://registry.example.com/left-pad/-/left-pad-1.3.0.tgz", p.GetResolved())
	assert.Equal(t, "git+https://github.com/acme/private.git#abc", p.GetPreviousResolved())
	require.Len(t, uses, 3)
	assert.Equal(t, "https://registry.example.com/left-pad/-/left-pad-1.3.0.tgz", uses[0].GetResolved())
	assert.Equal(t, "git+https://github.com/acme/private.git#abc", uses[1].GetResolved())
	assert.Equal(t, "//registry.example.com/left-pad/-/left-pad-1.3.0.tgz", uses[2].GetResolved())
	for _, rec := range got {
		b, err := proto.Marshal(rec)
		require.NoError(t, err)
		assert.NotContains(t, string(b), "s3cr3t")
	}
}

// TestEncodeLeavesOutABadValueOfOutsideData holds that one bad value from
// a manifest or an advisory database never stops the report. vet leaves
// out the package, the advisory or the score, and sends the rest.
func TestEncodeLeavesOutABadValueOfOutsideData(t *testing.T) {
	r := sampleReport()
	m := r.ManifestList[0]
	evil := m.Packages[0]
	evil.Insight.Scorecard.Score = 11
	evil.Insight.Vulnerabilities = append(evil.Insight.Vulnerabilities,
		model.Vulnerability{Summary: "an advisory with no id"},
		model.Vulnerability{ID: "GHSA-cvss-over-ten", CVSS: 12},
	)
	noPURL := &model.Package{ID: model.MustPackageVersion(model.EcosystemNpm, "a//b", "1.0.0"), Direct: true}
	require.Empty(t, noPURL.ID.PURL())
	m.Packages = append(m.Packages, noPURL)
	f := finding.ForPackage(finding.Meta{
		ControlID: "hygiene", Family: finding.FamilyHygiene, Severity: finding.SeverityLow, Title: "a//b",
	}, m.Path, noPURL, finding.Key{})
	r.FindingList = append(r.FindingList, &f)

	var b bytes.Buffer
	_, err := encode(context.Background(), r, &b)
	require.NoError(t, err)

	var advisories []*cloudreportv1.Vulnerability
	var scorecard bool
	for _, fr := range decode(t, b.Bytes()) {
		rec := fr.GetRecord()
		assert.NotEqual(t, "a//b", rec.GetPackage().GetId().GetName(), "the package with no PURL is out")
		assert.NotEqual(t, f.ID, rec.GetFinding().GetId(), "the finding on the package with no PURL is out")
		if rec.GetPackage().GetId().GetName() == "evil-colors" {
			scorecard = rec.GetPackage().GetInsight().HasScorecard()
		}
		if rec.GetPackageVulnerabilities().GetInsight() == cloudreportv1.PackageVulnerabilities_INSIGHT_KIND_CURRENT {
			advisories = append(advisories, rec.GetPackageVulnerabilities().GetVulnerabilities()...)
		}
	}
	assert.False(t, scorecard, "a score over 10 is out")
	require.Len(t, advisories, 2, "the advisory with no id is out")
	assert.Equal(t, "GHSA-cvss-over-ten", advisories[1].GetId())
	assert.Zero(t, advisories[1].GetCvss(), "a CVSS score over 10 is out")
	assert.InDelta(t, 7.5, advisories[0].GetCvss(), 0.001)
	assert.InDelta(t, 12, evil.Insight.Vulnerabilities[2].CVSS, 0.001, "the vet report keeps its value")
}
