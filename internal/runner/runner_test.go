package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/managed"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/config"
	"github.com/safedep/vet/v2/internal/credentials"
	"github.com/safedep/vet/v2/internal/engine"
	"github.com/safedep/vet/v2/internal/plugins/builtin"
	"github.com/safedep/vet/v2/internal/plugins/controls/cooldown"
	"github.com/safedep/vet/v2/internal/plugins/controls/workflow"
	"github.com/safedep/vet/v2/internal/plugins/enrichers"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/insights"
	"github.com/safedep/vet/v2/internal/plugins/sinks/plain"
	"github.com/safedep/vet/v2/internal/policy"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/internal/technique"
	"github.com/safedep/vet/v2/internal/tui/output"
	"github.com/safedep/vet/v2/internal/view"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/plugin/plugintest"
	"github.com/safedep/vet/v2/report"
	"github.com/safedep/vet/v2/test/acceptance/stub"
)

func TestLockableKeys(t *testing.T) {
	cases := []struct {
		name      string
		o         Options
		ephemeral bool
		want      []string
	}{
		{"no flag", Options{}, false, nil},
		{"ephemeral", Options{}, true, []string{"state.dir", "cache.dir"}},
		{"gate", Options{FailOn: "high", Policy: "p.yml"}, false, []string{"policy.fail_on", "policy.file"}},
		{
			"scan flags",
			Options{Strict: true, Exclude: []string{"docs"}, CooldownDays: 7},
			false,
			[]string{"scan.strict", "scan.exclude", "plugins.dependency-cooldown.options.days"},
		},
		{"scan packages", Options{Packages: "all"}, false, []string{"scan.packages"}},
		{"endpoint packages", Options{Packages: "all", Kind: report.ScanKindEndpoint}, false, []string{"endpoint.packages"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.o.lockableKeys(tc.ephemeral))
		})
	}
}

func TestOutcome(t *testing.T) {
	cases := []struct {
		name              string
		renderErr, runErr error
		want              int
	}{
		{"clean", nil, nil, app.ExitOK},
		{"gate", app.ErrGateFailed, nil, app.ExitGateFailed},
		{"strict", nil, engine.ErrStrict, app.ExitRuntime},
		{"strict and gate", app.ErrGateFailed, engine.ErrStrict, app.ExitRuntime},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := outcome(tc.renderErr, tc.runErr)
			assert.Equal(t, tc.want, app.ExitCode(err))
			if tc.runErr != nil {
				assert.ErrorContains(t, err, CodeStrict, "the strict message prints")
			}
		})
	}
}

func TestRetentionSkipsAStoppedScan(t *testing.T) {
	root := t.TempDir()
	store, err := state.Open(context.Background(), state.Options{StateDir: filepath.Join(root, "state")})
	require.NoError(t, err)
	cache, err := state.OpenCache(context.Background(), filepath.Join(root, "cache"))
	require.NoError(t, err)
	require.NoError(t, store.Close())
	require.NoError(t, cache.Close())

	var stderr bytes.Buffer
	prev := output.CurrentMode()
	output.SetMode(output.Plain)
	output.SetWriters(os.Stdout, &stderr)
	t.Cleanup(func() {
		output.SetMode(prev)
		output.SetWriters(os.Stdout, os.Stderr)
	})

	cases := []struct {
		name    string
		stopped bool
		warns   bool
	}{
		{"stopped", true, false},
		{"completed", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stderr.Reset()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.stopped {
				cancel()
			}
			cfg := config.Default()
			applyRetention(ctx, &cfg, store, cache)
			if tc.warns {
				assert.Contains(t, stderr.String(), "retention:", "a closed store fails, so the test sees that retention ran")
				return
			}
			assert.Empty(t, stderr.String())
		})
	}
}

func TestRenderPrintsTheReportStepBeforeTheReport(t *testing.T) {
	var term bytes.Buffer
	prev := output.CurrentMode()
	output.SetMode(output.Plain)
	output.SetWriters(&term, &term)
	t.Cleanup(func() {
		output.SetMode(prev)
		output.SetWriters(os.Stdout, os.Stderr)
	})
	sink, err := plain.New(plugin.MapConfig(nil))
	require.NoError(t, err)
	v := view.NewScan(view.Options{Target: "."})
	v.Stage(engine.StageReport, 4, 4)

	require.NoError(t, Render(context.Background(), plugintest.SampleReport(), v, []engine.Output{{Format: plain.Name, Sink: sink}}))

	step := strings.Index(term.String(), "[INFO] Report\n")
	require.GreaterOrEqual(t, step, 0, term.String())
	assert.Equal(t, 0, step, "the step line comes before the report:\n%s", term.String())
}

func TestPackagesOf(t *testing.T) {
	cases := []struct {
		name     string
		kind     report.ScanKind
		flag     string
		config   string
		endpoint string
		baseRef  string
		want     model.Packages
		err      string
	}{
		{name: "default", want: ""},
		{name: "flag", flag: "installed", want: model.PackagesInstalled},
		{name: "config", config: "all", want: model.PackagesAll},
		{name: "flag over config", flag: "declared", config: "all", want: model.PackagesDeclared},
		{name: "bad value", flag: "everything", err: `--packages "everything" is not valid`},
		{name: "base ref with installed", flag: "all", baseRef: "main", err: "--base-ref reads declared packages only"},
		{name: "base ref with declared", flag: "declared", baseRef: "main", want: model.PackagesDeclared},
		{name: "scan ignores endpoint.packages", endpoint: "all", want: ""},
		{name: "endpoint default", kind: report.ScanKindEndpoint, want: ""},
		{name: "endpoint ignores scan.packages", kind: report.ScanKindEndpoint, config: "all", want: ""},
		{name: "endpoint config", kind: report.ScanKindEndpoint, endpoint: "installed", want: model.PackagesInstalled},
		{name: "endpoint flag over config", kind: report.ScanKindEndpoint, flag: "declared", endpoint: "all", want: model.PackagesDeclared},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Scan: config.ScanConfig{Packages: tc.config}, Endpoint: config.EndpointConfig{Packages: tc.endpoint}}
			got, err := packagesOf(Options{Kind: tc.kind, Packages: tc.flag, BaseRef: tc.baseRef}, cfg)
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestPackagesFor(t *testing.T) {
	cases := []struct {
		set  model.Packages
		kind plugin.ArtifactKind
		want model.Packages
	}{
		{"", plugin.ArtifactDirectory, model.PackagesDeclared},
		{"", plugin.ArtifactImage, model.PackagesAll},
		{model.PackagesInstalled, plugin.ArtifactDirectory, model.PackagesInstalled},
		{model.PackagesDeclared, plugin.ArtifactImage, model.PackagesDeclared},
		{model.PackagesInstalled, plugin.ArtifactSBOM, model.PackagesDeclared},
		{"", plugin.ArtifactEndpoint, model.PackagesDeclared},
		{model.PackagesAll, plugin.ArtifactEndpoint, model.PackagesAll},
		{model.PackagesInstalled, plugin.ArtifactEndpoint, model.PackagesInstalled},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, packagesFor(tc.set, tc.kind), "%q on %s", tc.set, tc.kind)
	}
}

func TestPluginOriginNamesTheSource(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yml")
	require.NoError(t, os.WriteFile(file, []byte("plugins:\n  dependency-cooldown:\n    options:\n      days: 9\n"), 0o600))
	cases := []struct {
		name string
		opts config.LoadOptions
		days int
		want string
	}{
		{"default", config.LoadOptions{}, 0, ""},
		{"file", config.LoadOptions{ConfigFile: file, Plugins: builtin.ConfigPlugins()}, 0, "file config.yml"},
		{
			"variable", config.LoadOptions{
				LookupEnv: func(string) (string, bool) { return "", false },
				Environ:   func() []string { return []string{"VET_PLUGINS_DEPENDENCY_COOLDOWN_OPTIONS_DAYS=4"} },
				Plugins:   builtin.ConfigPlugins(),
			}, 0, "env VET_PLUGINS_DEPENDENCY_COOLDOWN_OPTIONS_DAYS",
		},
		{"flag over the file", config.LoadOptions{ConfigFile: file, Plugins: builtin.ConfigPlugins()}, 7, "flag --cooldown-days"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.opts.LookupEnv == nil {
				tc.opts.LookupEnv = func(string) (string, bool) { return "", false }
			}
			l, err := config.Load(tc.opts)
			require.NoError(t, err)
			s := settingsOf(&config.Runtime{Loaded: l}, tc.days, true)
			assert.Equal(t, tc.want, s.PluginOrigin(cooldown.Name, "days"))
		})
	}
}

func TestMarkAttacksOfAnOldReport(t *testing.T) {
	malware := &finding.Finding{ID: "f-1", ControlID: "malware"}
	vuln := &finding.Finding{ID: "f-2", ControlID: "vulnerability"}
	marked := &finding.Finding{ID: "f-3", ControlID: "padded-code", Attack: &finding.Attack{Technique: "kept"}}
	d := &report.Document{Records: []report.Record{
		{Kind: report.KindFinding, Finding: malware},
		{Kind: report.KindFinding, Finding: vuln},
		{Kind: report.KindFinding, Finding: marked},
	}}
	require.NoError(t, markAttacks(d))
	want, _ := technique.Attack(technique.MaliciousPackage)
	assert.Equal(t, &want, malware.Attack, "a finding of an attack control in an old report is an attack")
	assert.Nil(t, vuln.Attack)
	assert.Equal(t, "kept", marked.Attack.Technique, "a report that has the field keeps it")
}

func TestEnricherSpecsCarryTheCacheRule(t *testing.T) {
	keep := func(model.Enrichment) bool { return false }
	got := enricherSpecs(&enrichers.Set{Specs: []enrichers.Spec{
		{Name: insights.Name, Version: "1", Keep: keep},
		{Name: "other", Version: "2"},
	}})
	require.Len(t, got, 2)
	require.NotNil(t, got[0].Keep, "the engine gets the cache rule of the enricher")
	assert.False(t, got[0].Keep(model.Enrichment{}))
	assert.True(t, got[0].Prior)
	assert.Nil(t, got[1].Keep, "an enricher with no rule keeps each result")
	assert.False(t, got[1].Prior)
}

func TestTrustsActionsLock(t *testing.T) {
	const ghes = "github:\n  api_url: https://github.acme.internal/api/v3\n"
	option := func(v string) string {
		return "plugins:\n  workflow:\n    options:\n      trust_actions_lock: " + v + "\n"
	}
	ghesRunner := map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_API_URL": "https://github.acme.internal/api/v3"}
	cases := []struct {
		name      string
		config    string
		env       map[string]string
		want      bool
		wantLeave bool
		wantErr   bool
	}{
		{name: "GitHub.com", want: true, wantLeave: true},
		{name: "GHE.com", config: "github:\n  api_url: https://api.acme.ghe.com\n", want: true, wantLeave: true},
		{name: "GitHub Enterprise Server", config: ghes},
		{name: "GitHub Actions run on GitHub Enterprise Server", env: ghesRunner},
		{name: "GITHUB_API_URL outside GitHub Actions", env: map[string]string{"GITHUB_API_URL": "https://github.acme.internal/api/v3"}, want: true, wantLeave: true},
		{name: "github.api_url over GITHUB_API_URL", config: "github:\n  api_url: https://api.github.com\n", env: ghesRunner, want: true, wantLeave: true},
		{name: "option set on GitHub Enterprise Server", config: ghes + option("true"), want: true, wantLeave: true},
		{name: "option off on GitHub.com", config: option("false"), want: false, wantLeave: true},
		{name: "option in another letter case", config: "plugins:\n  workflow:\n    options:\n      Trust_Actions_Lock: false\n", want: false, wantLeave: true},
		{name: "option with no value", config: ghes + option("")},
		{name: "option that is not a bool", config: option(`"yes"`), wantErr: true},
		{name: "other workflow option that is not valid", config: "plugins:\n  workflow:\n    enabled: false\n    options:\n      allow_unpinned: ['[']\n", want: true, wantLeave: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "config.yml")
			require.NoError(t, os.WriteFile(file, []byte(tc.config), 0o600))
			l, err := config.Load(config.LoadOptions{ConfigFile: file, LookupEnv: func(string) (string, bool) { return "", false }, Plugins: builtin.ConfigPlugins()})
			require.NoError(t, err)
			rt := &config.Runtime{Loaded: l}
			getenv := func(k string) string { return tc.env[k] }
			got, err := TrustsActionsLock(rt, getenv)
			leave, leaveErr := FixLeavesActionsLock(rt, getenv)
			if tc.wantErr {
				assert.Error(t, err)
				assert.Error(t, leaveErr)
				return
			}
			require.NoError(t, err)
			require.NoError(t, leaveErr)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.wantLeave, leave, "the fix leaves the listed files")
			assert.Equal(t, tc.want, settingsOf(rt, 0, got).PluginOptions(workflow.Name)[workflow.OptionTrustActionsLock])
		})
	}
}

func TestControlsTakeTheBuiltInStateOfTheirPlugin(t *testing.T) {
	off := false
	cfg := &config.Config{Plugins: map[string]config.PluginConfig{"vulnerability": {Enabled: &off}}}
	s := pluginSettings{cfg: cfg}
	assert.False(t, s.PluginEnabled("vulnerability"), "a layer turns a control off")
	assert.True(t, s.PluginEnabled("malware"), "a control with no key is on, as builtin says")
	assert.False(t, s.PluginEnabled("tenant-policy"), "a plugin that is off by default stays off")
}

// TestOutputsGiveTheTableTheModeOfItsDestination draws a table format
// while stderr is a rich terminal. A file and a pipe get plain text. Only
// stdout on a terminal gets rich text.
func TestOutputsGiveTheTableTheModeOfItsDestination(t *testing.T) {
	prev := output.CurrentMode()
	t.Cleanup(func() {
		output.SetMode(prev)
		output.SetStdoutTerminal(nil)
		output.SetWidthOverride(0)
	})
	output.SetMode(output.Rich)
	output.SetWidthOverride(120)
	cases := []struct {
		name     string
		terminal bool
		out      string
		reports  []string
		at       int
		rich     bool
	}{
		{name: "file", terminal: true, out: "json", reports: []string{"table=" + filepath.Join(t.TempDir(), "t.txt")}, at: 1},
		{name: "stdout to a pipe", out: "table"},
		{name: "stdout on a terminal", terminal: true, out: "table", rich: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			output.SetStdoutTerminal(func() bool { return tc.terminal })
			cfg := config.Default()
			outs, err := Outputs(&cfg, tc.out, tc.reports, nil)
			require.NoError(t, err)
			got := string(plugintest.TestSink(t, outs[tc.at].Sink, plugintest.SampleReport()))
			assert.Equal(t, tc.rich, strings.Contains(got, "╭"), got)
			assert.Equal(t, !tc.rich, strings.Contains(got, "+---"), got)
		})
	}
}

func TestCryptoProfileIsInTheOptionsHash(t *testing.T) {
	hashOf := func(h hashed) string {
		s, err := state.OptionsHash(h)
		require.NoError(t, err)
		return s
	}
	none := hashOf(hashed{API: "https://api.test"})
	nist := hashOf(hashed{API: "https://api.test", CryptoProfile: "nist-ir-8547", CryptoRules: 4})
	nsa := hashOf(hashed{API: "https://api.test", CryptoProfile: "nsa-2026-12", CryptoRules: 4})
	newer := hashOf(hashed{API: "https://api.test", CryptoProfile: "nist-ir-8547", CryptoRules: 5})
	assert.Len(t, map[string]bool{none: true, nist: true, nsa: true, newer: true}, 4)

	b, err := json.Marshal(hashed{API: "https://api.test"})
	require.NoError(t, err)
	assert.NotContains(t, string(b), "crypto", "a scan with no profile keeps the hash of a scan before the crypto engine")
}

// TestCheckoutIsInTheOptionsHash holds that vet does not continue a stopped
// scan of another commit or branch. The header of the stopped scan names
// them, so SafeDep Cloud would place the report on the wrong version.
func TestCheckoutIsInTheOptionsHash(t *testing.T) {
	hashOf := func(h hashed) string {
		s, err := state.OptionsHash(h)
		require.NoError(t, err)
		return s
	}
	a := hashOf(hashed{API: "https://api.test", GitSHA: "1111111111111111111111111111111111111111"})
	b := hashOf(hashed{API: "https://api.test", GitSHA: "2222222222222222222222222222222222222222"})
	assert.NotEqual(t, a, b)
	main := hashOf(hashed{API: "https://api.test", GitRef: "refs/heads/main", GitSHA: "1111111111111111111111111111111111111111"})
	assert.NotEqual(t, a, main)

	j, err := json.Marshal(hashed{API: "https://api.test"})
	require.NoError(t, err)
	assert.NotContains(t, string(j), "git_", "a scan outside a git working tree keeps its hash")
}

func evaluatorOf(t *testing.T, when string) *policy.Evaluator {
	t.Helper()
	p, err := policy.Load([]plugin.PolicyDoc{{Name: "p.yml", Content: []byte("version: 2\nrules:\n  - id: r\n    when: " + when + "\n    action: fail\n")}})
	require.NoError(t, err)
	return policy.NewEvaluator(p, policy.Options{})
}

func TestSkippedChecksWarnOnlyForARuleOnThem(t *testing.T) {
	all := []string{"insights", "malysis", "actionrefs"}
	malware := evaluatorOf(t, `finding.family == "malware"`)
	crypto := evaluatorOf(t, `finding.family == "crypto" && finding.crypto.status == "broken"`)
	assert.Equal(t, "the preset cbom turns off the vulnerability, license, malware and action commit checks, so a policy rule on those findings matches nothing",
		skippedWarning("cbom", all, malware))
	assert.Equal(t, "the config turns off the malware checks, so a policy rule on those findings matches nothing",
		skippedWarning("", []string{"malysis"}, malware))
	assert.Empty(t, skippedWarning("cbom", all, crypto), "a crypto-only policy gives no warning")
	assert.Empty(t, skippedWarning("cbom", all, evaluatorOf(t, `finding.family == "crypto" && finding.crypto.deprecated_after != ""`)),
		"a crypto field that starts with a word of a skipped check gives no warning")
	assert.Empty(t, skippedWarning("cbom", []string{"insights"}, malware), "the rule names a check that runs")
	assert.Empty(t, skippedWarning("cbom", nil, malware))
	assert.Empty(t, skippedWarning("cbom", all, policy.NewEvaluator(nil, policy.Options{})), "no policy, no warning")
}

func TestSkippedEnrichers(t *testing.T) {
	off := false
	cases := []struct {
		name    string
		plugins map[string]config.PluginConfig
		preset  string
		want    []string
	}{
		{"the defaults", nil, "", nil},
		{"the defaults with a preset", nil, "cbom", nil},
		{"insights and malysis off with no preset", map[string]config.PluginConfig{"insights": {Enabled: &off}, "malysis": {Enabled: &off}}, "", []string{"insights", "malysis"}},
		{"actionrefs off with no preset is the output of v2", map[string]config.PluginConfig{"actionrefs": {Enabled: &off}}, "", nil},
		{"actionrefs off with a preset", map[string]config.PluginConfig{"actionrefs": {Enabled: &off}}, "cbom", []string{"actionrefs"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Plugins = tc.plugins
			assert.Equal(t, tc.want, skippedEnrichers(&cfg, tc.preset))
		})
	}
}

// TestNeedsSafeDep guards the workload identity exchange. A scan that
// makes no call to SafeDep Cloud must not send the identity token of the
// job. That includes an endpoint audit whose sync the cloud gate turns off.
func TestNeedsSafeDep(t *testing.T) {
	off := false
	both := map[string]config.PluginConfig{"insights": {Enabled: &off}, "malysis": {Enabled: &off}}
	noConfig := managed.Snapshot{Mode: managed.LoadedUnconfigured}
	inventoryOff := managed.Snapshot{Mode: managed.LoadedManaged, Source: "/etc/safedep/cloud.yml", Document: managed.Document{
		Cloud:    managed.Cloud{Tenant: "acme.safedep.io"},
		UseCases: map[string]managed.UseCase{"inventory": {Enabled: &off}},
	}}
	cases := []struct {
		name    string
		plugins map[string]config.PluginConfig
		kind    report.ScanKind
		snap    managed.Snapshot
		want    bool
	}{
		{"the defaults", nil, report.ScanKindScan, noConfig, true},
		{"both enrichers off", both, report.ScanKindScan, noConfig, false},
		{"only malysis off", map[string]config.PluginConfig{"malysis": {Enabled: &off}}, report.ScanKindScan, noConfig, true},
		{"an endpoint audit sends the inventory", both, report.ScanKindEndpoint, noConfig, true},
		{"the cloud gate turns the sync off", both, report.ScanKindEndpoint, inventoryOff, false},
		{"the cloud gate leaves the lookups on", nil, report.ScanKindEndpoint, inventoryOff, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Plugins = tc.plugins
			assert.Equal(t, tc.want, needsSafeDep(&cfg, tc.kind, credentials.NewLink(tc.snap)))
		})
	}
}

func TestCryptoDiagnostics(t *testing.T) {
	nist := &report.CryptoInfo{Profile: "nist-ir-8547", RulesVersion: 4}
	assert.Empty(t, cryptoDiagnostics(nil, nil, true), "no profile")
	assert.Empty(t, cryptoDiagnostics(nil, nil, false), "no profile and no code analysis")
	assert.Empty(t, cryptoDiagnostics(nist, nil, true))
	d := cryptoDiagnostics(nist, nil, false)
	require.Len(t, d, 1)
	assert.Equal(t, CodeCryptoNoCode, d[0].Code)
	d = cryptoDiagnostics(nil, nist, true)
	require.Len(t, d, 1)
	assert.Equal(t, CodeCryptoOff, d[0].Code)
	assert.Contains(t, d[0].Message, "plugins.crypto.enabled is false")
}

// TestInventoryLinked guards the cloud gate of the inventory sync: the gate
// turns the sync off before vet looks at the credentials, and with no cloud
// config the credentials decide as before.
func TestInventoryLinked(t *testing.T) {
	off := false
	key, err := cloud.NewAPIKeyCredential("sk_test", "acme.safedep.io")
	require.NoError(t, err)
	login := &credentials.Result{Credentials: key}
	inventoryOff := managed.Snapshot{Mode: managed.LoadedUser, Source: "cloud.yml", Document: managed.Document{
		Cloud:    managed.Cloud{Tenant: "acme.safedep.io"},
		UseCases: map[string]managed.UseCase{"inventory": {Enabled: &off}},
	}}
	cases := []struct {
		name  string
		snap  managed.Snapshot
		creds *credentials.Result
		want  bool
	}{
		{"no config with a login", managed.Snapshot{Mode: managed.LoadedUnconfigured}, login, true},
		{"no config and anonymous", managed.Snapshot{Mode: managed.LoadedUnconfigured}, &credentials.Result{}, false},
		{"gate off with a login", inventoryOff, login, false},
		{"config not valid", managed.Snapshot{Mode: managed.LoadedInvalidConfig, Source: "cloud.yml", Err: errors.New("cloud.yml: line 1: not valid")}, login, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, inventoryLinked(credentials.NewLink(tc.snap), tc.creds))
		})
	}
}

// TestOpenCloud guards the one host and the one credential of a run. On a
// managed endpoint the workload identity exchange and the package lookups
// go to the cloud.endpoint_url of the shared managed file, and
// cloud.endpoints.api and SAFEDEP_CLOUD_DATA_ADDR do not apply. In the
// other modes they apply as before.
func TestOpenCloud(t *testing.T) {
	cases := []struct {
		name    string
		snap    func(managedAddr string) managed.Snapshot
		managed bool
	}{
		{"no config", func(string) managed.Snapshot { return managed.Snapshot{Mode: managed.LoadedUnconfigured} }, false},
		{"user cloud file", func(string) managed.Snapshot {
			return managed.Snapshot{Mode: managed.LoadedUser, Source: "cloud.yml", Document: managed.Document{Cloud: managed.Cloud{Tenant: "acme.safedep.io"}}}
		}, false},
		{"shared managed file", func(addr string) managed.Snapshot {
			return managed.Snapshot{Mode: managed.LoadedManaged, Source: "/etc/safedep/cloud.yml", Document: managed.Document{
				Cloud: managed.Cloud{Tenant: "acme.safedep.io", EndpointURL: "https://" + addr},
			}}
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			viaFile, viaUser := startStub(t), startStub(t)
			viaFile.SetWorkloadEnv(t, "acme.safedep.io")
			t.Setenv("SAFEDEP_CLOUD_DATA_ADDR", viaUser.Addr())
			cfg := config.Default()
			cfg.Cloud.Endpoints.API = viaUser.URL()

			cl, err := OpenCloud(&cfg, credentials.NewLink(tc.snap(viaFile.Addr())))
			require.NoError(t, err)
			t.Cleanup(func() { RevokeWorkload(context.Background(), cl.Creds) })
			err = cl.Creds.Exchange(context.Background())

			// The user stub refuses the ID token that the other stub issued.
			want, other, api := viaUser, viaFile, viaUser.URL()
			if tc.managed {
				want, other, api = viaFile, viaUser, "https://"+viaFile.Addr()
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
			assert.Equal(t, 1, want.Calls(stub.Exchange))
			assert.Zero(t, other.Calls(stub.Exchange))
			assert.Equal(t, api, cl.APIURL)
			assert.Equal(t, api, cl.Enrichers(&cfg).APIURL, "the package lookups use the API of the run")
		})
	}
}

func startStub(t *testing.T) *stub.Server {
	t.Helper()
	s, err := stub.Start(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}
