package enrichers

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/safedep/vet/v2/internal/credentials"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/actionrefs"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/insights"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/malysis"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/plugin/plugintest"
	"github.com/safedep/vet/v2/report"
	"github.com/safedep/vet/v2/test/acceptance/stub"
)

func startStub(t *testing.T) *stub.Server {
	t.Helper()
	s, err := stub.Start(filepath.Join("..", "..", "..", "test", "acceptance", "stub", "fixtures"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func build(t *testing.T, s *stub.Server) map[string]plugin.Enricher {
	t.Helper()
	set, err := Build(Options{CommunityURL: s.URL(), APIURL: s.URL(), Workers: 4, TTL: time.Hour})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, set.Close()) })
	out := map[string]plugin.Enricher{}
	for _, sp := range set.Specs {
		out[sp.Name] = sp.Plugin
	}
	return out
}

func npm(name, version string) *model.Package {
	return &model.Package{ID: model.MustPackageVersion(model.EcosystemNpm, name, version)}
}

func TestInsights(t *testing.T) {
	s := startStub(t)
	en := build(t, s)[insights.Name]
	pad, unknown := npm("left-pad", "1.3.0"), npm("nope", "1.0.0")
	plugintest.TestEnricher(t, en, []*model.Package{pad, unknown})

	require.NotNil(t, pad.Insight)
	in := pad.Insight
	assert.Equal(t, []string{"WTFPL"}, in.Licenses)
	assert.True(t, in.Deprecated)
	assert.Equal(t, int64(1000), in.Downloads)
	assert.Equal(t, "1.3.0", in.LatestVersion)
	assert.Equal(t, "https://github.com/stevemao/left-pad", in.SourceRepo)
	require.NotNil(t, in.PublishedAt)
	assert.Equal(t, 2018, in.PublishedAt.Year())
	require.NotNil(t, in.Scorecard)
	assert.InDelta(t, 3.5, in.Scorecard.Score, 0.01)
	assert.Contains(t, in.Scorecard.Checks, "Maintained")
	require.Len(t, in.Vulnerabilities, 1)
	v := in.Vulnerabilities[0]
	assert.Equal(t, "GHSA-stub-0001", v.ID)
	assert.Equal(t, []string{"CVE-2026-0001"}, v.Aliases)
	assert.Equal(t, "high", v.Severity)
	assert.InDelta(t, 7.5, v.CVSS, 0.01)

	assert.Nil(t, unknown.Insight, "an unknown package has no data")
	assert.Equal(t, 2, s.Calls(stub.Insights))
}

func TestMalysis(t *testing.T) {
	s := startStub(t)
	en := build(t, s)[malysis.Name]
	cases := []struct {
		pkg           *model.Package
		malicious     bool
		verified      bool
		confidence    string
		wantReportURL string
	}{
		{pkg: npm("safedep-test-pkg", "0.1.3"), malicious: true, verified: true, confidence: "high", wantReportURL: malysis.ReportURL + "stub-malicious"},
		{pkg: npm("stub-suspicious", "1.0.0"), malicious: true, confidence: "medium", wantReportURL: malysis.ReportURL + "stub-suspicious"},
		{pkg: npm("stub-verified-safe", "1.0.0"), verified: true, confidence: "medium", wantReportURL: malysis.ReportURL + "stub-verified-safe"},
		{pkg: npm("lodash", "4.17.21")},
	}
	pkgs := make([]*model.Package, 0, len(cases))
	for _, tc := range cases {
		pkgs = append(pkgs, tc.pkg)
	}
	plugintest.TestEnricher(t, en, pkgs)

	for _, tc := range cases {
		t.Run(tc.pkg.ID.String(), func(t *testing.T) {
			a := tc.pkg.Malware
			require.NotNil(t, a)
			assert.Equal(t, tc.malicious, a.Malicious)
			assert.Equal(t, tc.verified, a.Verified, "only a verification record verifies the verdict")
			if tc.wantReportURL != "" {
				assert.Equal(t, tc.confidence, a.Confidence)
				assert.Equal(t, tc.wantReportURL, a.ReportURL)
			}
		})
	}
}

func TestFailOpen(t *testing.T) {
	cases := []struct {
		name string
		code codes.Code
		want error
	}{
		{name: "unavailable", code: codes.Unavailable, want: plugin.ErrUnavailable},
		{name: "deadline", code: codes.DeadlineExceeded, want: plugin.ErrUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := startStub(t)
			s.Fail(stub.Insights, tc.code)
			err := build(t, s)[insights.Name].Enrich(context.Background(), []*model.Package{npm("left-pad", "1.3.0")})
			assert.ErrorIs(t, err, tc.want)
		})
	}

	s := startStub(t)
	s.Fail(stub.Malysis, codes.PermissionDenied)
	err := build(t, s)[malysis.Name].Enrich(context.Background(), []*model.Package{npm("left-pad", "1.3.0")})
	require.Error(t, err)
	assert.NotErrorIs(t, err, plugin.ErrUnavailable, "a denied call is an error, not an outage")
}

// TestPackagesThatStayOnTheMachine checks that the SafeDep enrichers send no
// request for a package that SafeDep does not serve (gap G2) or that vet
// keeps on the machine (FOU-690). Only a kept package gets a diagnostic.
func TestPackagesThatStayOnTheMachine(t *testing.T) {
	cases := []struct {
		name string
		id   model.PackageVersion
		diag string
	}{
		{name: "pub", id: model.MustPackageVersion(model.EcosystemPub, "http", "1.0.0")},
		{
			name: "huggingface",
			id:   model.MustPackageVersion(model.EcosystemHuggingFace, "acme/private-model", "0123456789abcdef0123456789abcdef01234567"),
			diag: "vet does not send the names of huggingface packages to SafeDep, so %s did not check them.",
		},
	}
	services := []struct {
		enricher, service string
		stub              string
	}{
		{insights.Name, "SafeDep Insights", stub.Insights},
		{malysis.Name, "SafeDep Threat Intel", stub.Malysis},
	}
	for _, tc := range cases {
		for _, sv := range services {
			t.Run(tc.name+"/"+sv.enricher, func(t *testing.T) {
				s := startStub(t)
				en := build(t, s)[sv.enricher]
				p := &model.Package{ID: tc.id}
				require.NoError(t, en.Enrich(context.Background(), []*model.Package{p}))
				assert.True(t, p.Empty(), "the enricher sets no data")
				assert.Zero(t, s.Calls(sv.stub), "the enricher sends no request")
				var msgs []string
				for _, d := range en.(plugin.Diagnoser).Diagnostics() {
					assert.Equal(t, report.CodeEnrichNotSent, d.Code)
					msgs = append(msgs, d.Message)
				}
				if tc.diag == "" {
					assert.Empty(t, msgs)
					return
				}
				assert.Equal(t, []string{fmt.Sprintf(tc.diag, sv.service)}, msgs)
			})
		}
	}
}

func TestProbe(t *testing.T) {
	s := startStub(t)
	set, err := Build(Options{CommunityURL: s.URL(), APIURL: s.URL(), Workers: 1, TTL: time.Hour})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, set.Close()) })
	for name, err := range set.Probe(context.Background()) {
		assert.NoError(t, err, name)
	}
	s.Fail(stub.Insights, codes.Unavailable)
	got := set.Probe(context.Background())
	assert.ErrorIs(t, got[insights.Name], plugin.ErrUnavailable)
	assert.NoError(t, got[malysis.Name])
}

func TestThreatIntelCachesLessThanInsights(t *testing.T) {
	s := startStub(t)
	cases := []struct {
		name        string
		ttl         time.Duration
		threatIntel time.Duration
	}{
		{"the default ttl", 24 * time.Hour, malysis.MaxTTL},
		{"a short ttl", time.Hour, time.Hour},
		{"no cache", 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			set, err := Build(Options{CommunityURL: s.URL(), APIURL: s.URL(), Workers: 1, TTL: tc.ttl})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, set.Close()) })
			specs := map[string]Spec{}
			for _, sp := range set.Specs {
				specs[sp.Name] = sp
			}
			assert.Equal(t, tc.ttl, specs[insights.Name].TTL)
			require.NotNil(t, specs[insights.Name].Keep)
			assert.False(t, specs[insights.Name].Keep(model.Enrichment{Insight: &model.Insight{LatestVersion: "2.0.0"}}), "an insight with no publish date is not cached")
			assert.Equal(t, tc.threatIntel, specs[malysis.Name].TTL)
			require.NotNil(t, specs[malysis.Name].Keep)
			assert.False(t, specs[malysis.Name].Keep(model.Enrichment{}), "a missing verdict is not cached")
		})
	}
}

func TestActionRefsCachesOnlyAPinWithData(t *testing.T) {
	s := startStub(t)
	refs, err := actionrefs.New(plugin.MapConfig(nil), nil, s.URL())
	require.NoError(t, err)
	set, err := Build(Options{CommunityURL: s.URL(), APIURL: s.URL(), Workers: 1, TTL: time.Hour, ActionRefs: refs})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, set.Close()) })
	for _, sp := range set.Specs {
		if sp.Name != actionrefs.Name {
			continue
		}
		require.NotNil(t, sp.Keep)
		assert.False(t, sp.Keep(model.Enrichment{}), "a pin with no data is checked again on the next scan")
		assert.True(t, sp.Keep(model.Enrichment{Action: &model.ActionCommit{}}))
		return
	}
	t.Fatal("no actionrefs spec")
}

// TestBuildWithAWorkloadCredential guards the two outcomes of the workload
// identity exchange. After an exchange, the SafeDep enrichers send the
// workload credential. After a refused exchange, the set has no SafeDep
// enricher, so the scan makes no call that fails with the same error.
func TestBuildWithAWorkloadCredential(t *testing.T) {
	cases := []struct {
		name      string
		refuse    bool
		wantSpecs []string
	}{
		{name: "exchange", wantSpecs: []string{insights.Name, malysis.Name}},
		{name: "refused exchange", refuse: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := startStub(t)
			s.SetWorkloadEnv(t, "acme.safedep.io")
			if tc.refuse {
				s.Fail(stub.Exchange, codes.PermissionDenied)
			}
			creds, err := credentials.Resolve(credentials.Options{})
			require.NoError(t, err)
			assert.Equal(t, tc.refuse, creds.Exchange(context.Background()) != nil)

			set, err := Build(Options{CommunityURL: s.URL(), APIURL: s.URL(), Credentials: creds, Workers: 1, TTL: time.Hour})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, set.Close()) })
			var names []string
			for _, sp := range set.Specs {
				names = append(names, sp.Name)
			}
			assert.Equal(t, tc.wantSpecs, names)

			for name, err := range set.Probe(context.Background()) {
				assert.NoError(t, err, name)
			}
			assert.Equal(t, len(tc.wantSpecs), s.Calls(stub.Workload))
		})
	}
}

func specNames(set *Set) []string {
	var out []string
	for _, sp := range set.Specs {
		out = append(out, sp.Name)
	}
	return out
}

func TestBuildWithInsightsOff(t *testing.T) {
	s := startStub(t)
	set, err := Build(Options{CommunityURL: s.URL(), APIURL: s.URL(), Workers: 1, NoInsights: true})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, set.Close()) })
	assert.Equal(t, []string{malysis.Name}, specNames(set))
	assert.Len(t, set.conns, 1)
}

func TestBuildWithBothOffDialsNothing(t *testing.T) {
	set, err := Build(Options{CommunityURL: "http://127.0.0.1:9", Workers: 1, NoInsights: true, NoMalysis: true})
	require.NoError(t, err)
	assert.Empty(t, set.Specs)
	assert.Empty(t, set.conns)
	assert.Empty(t, set.Probe(context.Background()))
}
