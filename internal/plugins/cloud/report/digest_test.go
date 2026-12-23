package report

import (
	"testing"

	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func packageRecord(downloads, stars int64, license string) *cloudreportv1.CloudReportRecord {
	insight := func() *cloudreportv1.Insight {
		return cloudreportv1.Insight_builder{Downloads: downloads, Stars: stars, Licenses: []string{license}}.Build()
	}
	return cloudreportv1.CloudReportRecord_builder{Package: cloudreportv1.Package_builder{
		Id:      cloudreportv1.PackageIdentity_builder{Purl: "pkg:npm/left-pad@1.3.0", Name: "left-pad", Version: "1.3.0"}.Build(),
		Insight: insight(), PreviousInsight: insight(),
	}.Build()}.Build()
}

func findingRecord(severity cloudreportv1.Severity) *cloudreportv1.CloudReportRecord {
	return cloudreportv1.CloudReportRecord_builder{Finding: cloudreportv1.Finding_builder{
		Id: "f-1", ControlId: "malware", Family: "malware", Severity: severity, Title: "Malicious package",
	}.Build()}.Build()
}

func digestOf(t *testing.T, records ...*cloudreportv1.CloudReportRecord) []byte {
	t.Helper()
	var d contentDigest
	for _, rec := range records {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(rec)
		require.NoError(t, err)
		d.add(b, rec)
	}
	return d.sum()
}

// TestContentDigest holds the rules of the content digest. SafeDep Cloud
// computes it again and refuses a report with another value, and it skips
// the detail of a scan whose digest did not change.
func TestContentDigest(t *testing.T) {
	pkg := packageRecord(100, 5, "MIT")
	high := findingRecord(cloudreportv1.Severity_SEVERITY_HIGH)
	base := digestOf(t, pkg, high)
	require.Len(t, base, 32)

	diagnostic := cloudreportv1.CloudReportRecord_builder{Diagnostic: cloudreportv1.Diagnostic_builder{
		Level: cloudreportv1.Diagnostic_LEVEL_WARNING, Code: "x",
	}.Build()}.Build()
	control := cloudreportv1.CloudReportRecord_builder{ControlName: cloudreportv1.ControlName_builder{Id: "malware"}.Build()}.Build()
	entryPoints := cloudreportv1.CloudReportRecord_builder{EntryPoints: cloudreportv1.EntryPoints_builder{
		List: []*cloudreportv1.EntryPoint{cloudreportv1.EntryPoint_builder{Function: "main"}.Build()},
	}.Build()}.Build()

	same := map[string][]*cloudreportv1.CloudReportRecord{
		"another order":                  {high, pkg},
		"other downloads and stars":      {packageRecord(9999, 77, "MIT"), high},
		"a diagnostic":                   {pkg, high, diagnostic},
		"a control name and entry point": {control, entryPoints, pkg, high},
	}
	for name, records := range same {
		assert.Equal(t, base, digestOf(t, records...), name)
	}
	other := map[string][]*cloudreportv1.CloudReportRecord{
		"another severity": {pkg, findingRecord(cloudreportv1.Severity_SEVERITY_CRITICAL)},
		"another license":  {packageRecord(100, 5, "Apache-2.0"), high},
		"one more record":  {pkg, high, findingRecord(cloudreportv1.Severity_SEVERITY_LOW)},
	}
	for name, records := range other {
		assert.NotEqual(t, base, digestOf(t, records...), name)
	}
}
