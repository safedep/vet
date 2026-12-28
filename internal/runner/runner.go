// Package runner wires a scan from the config of a run: the state, the
// source, the extractors, the enrichers, the controls, the policy, the
// views and the report destinations. The scan and endpoint commands share
// it, because command packages do not import each other.
package runner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/safedep/dry/environment"
	"github.com/safedep/dry/localdb"
	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/dry/usefulerror"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/config"
	"github.com/safedep/vet/v2/internal/credentials"
	"github.com/safedep/vet/v2/internal/engine"
	"github.com/safedep/vet/v2/internal/github"
	"github.com/safedep/vet/v2/internal/github/actionslock"
	"github.com/safedep/vet/v2/internal/overview"
	"github.com/safedep/vet/v2/internal/plugins/builtin"
	"github.com/safedep/vet/v2/internal/plugins/cloud/inventory"
	"github.com/safedep/vet/v2/internal/plugins/cloud/tenantpolicy"
	"github.com/safedep/vet/v2/internal/plugins/controls"
	"github.com/safedep/vet/v2/internal/plugins/controls/cooldown"
	cryptoctl "github.com/safedep/vet/v2/internal/plugins/controls/crypto"
	"github.com/safedep/vet/v2/internal/plugins/controls/workflow"
	"github.com/safedep/vet/v2/internal/plugins/enrichers"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/actionrefs"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/codeusage"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/insights"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/malysis"
	"github.com/safedep/vet/v2/internal/plugins/extractors"
	"github.com/safedep/vet/v2/internal/plugins/sinks"
	"github.com/safedep/vet/v2/internal/plugins/sources"
	"github.com/safedep/vet/v2/internal/plugins/sources/git"
	"github.com/safedep/vet/v2/internal/policy"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/internal/symbols"
	"github.com/safedep/vet/v2/internal/tui"
	"github.com/safedep/vet/v2/internal/tui/banner"
	"github.com/safedep/vet/v2/internal/tui/escape"
	"github.com/safedep/vet/v2/internal/tui/output"
	"github.com/safedep/vet/v2/internal/version"
	"github.com/safedep/vet/v2/internal/view"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// Options are the inputs of a scan, from the flags of the command.
type Options struct {
	Target string
	// Source builds the source that replaces the one that vet builds from
	// Target, for example the endpoint source of vet endpoint audit. It gets
	// the config and the package selection of the run.
	Source  func(*config.Config, model.Packages) plugin.Source
	Kind    report.ScanKind
	BaseRef string

	FailOn  string
	Policy  string
	Reports []string
	// Reach is the --reach value, or empty.
	Reach string
	// Entrypoints are the --entrypoint values. They join the entry points
	// of the config.
	Entrypoints []string
	// EntrypointsOnly is --entrypoints-only.
	EntrypointsOnly bool
	// Packages is the --packages value, or empty.
	Packages string
	// Preset is the --preset value, or empty.
	Preset string

	Strict  bool
	Resume  bool
	Fresh   bool
	NoCache bool
	Exclude []string
	// CooldownDays sets plugins.dependency-cooldown.options.days when it
	// is not zero.
	CooldownDays int

	State state.Flags
}

// RegisterFlags registers the flags that every scan command takes: the
// gate, the reports, the state and the cooldown window.
func (o *Options) RegisterFlags(c *cobra.Command) {
	f := c.Flags()
	f.StringVar(&o.FailOn, "fail-on", "", "Exit 1 on a finding at this severity or above, or on an attack with attacks")
	f.StringVar(&o.Policy, "policy", "", "Policy v2 file, directory or name")
	f.StringArrayVar(&o.Reports, "report", nil, "Also write the report as FORMAT=PATH. Repeatable")
	f.BoolVar(&o.Strict, "strict", false, "Exit 3 when the report has a diagnostic")
	f.BoolVar(&o.Resume, "resume", false, "Continue the stopped scan, however old it is")
	f.BoolVar(&o.Fresh, "fresh", false, "Start a new scan in place of a stopped one")
	f.BoolVar(&o.NoCache, "no-cache", false, "Ignore and refresh the cached enrichments")
	f.IntVar(&o.CooldownDays, "cooldown-days", 0, "Days of the dependency cooldown window")
	o.State.Register(f)
	c.MarkFlagsMutuallyExclusive("resume", "fresh")
}

// packagesOf returns the --packages value, else the packages key of the
// scan kind, or empty for the default of each artifact kind.
func packagesOf(o Options, cfg *config.Config) (model.Packages, error) {
	key := cfg.Scan.Packages
	if o.Kind == report.ScanKindEndpoint {
		key = cfg.Endpoint.Packages
	}
	p := model.Packages(cmp.Or(o.Packages, key))
	if p != "" && !slices.Contains(model.PackagesValues, p) {
		return "", app.UsageError(fmt.Sprintf("--packages %q is not valid", p), "Use declared, installed or all.")
	}
	if o.BaseRef != "" && p.Installed() {
		return "", app.UsageError("--base-ref reads declared packages only, because git does not hold installed packages",
			"Remove --base-ref, or scan with --packages declared.")
	}
	return p, nil
}

// packagesFor returns where vet finds the packages of an artifact. An image
// holds installed packages, so it reads both by default. The selection
// applies to directories, images and the --projects folders of an endpoint.
// With no selection, the endpoint source names each file as control only,
// so the engine runs no package extractor on it.
func packagesFor(p model.Packages, k plugin.ArtifactKind) model.Packages {
	switch {
	case k == plugin.ArtifactEndpoint:
		return cmp.Or(p, model.PackagesDeclared)
	case k != plugin.ArtifactDirectory && k != plugin.ArtifactImage:
		return model.PackagesDeclared
	case p != "":
		return p
	case k == plugin.ArtifactImage:
		return model.PackagesAll
	}
	return model.PackagesDeclared
}

// lockableKeys are the config keys of the scan flags that the user set. A
// managed file with lockdown refuses each of them. --ephemeral replaces the
// state and cache directories, so it changes state.dir and cache.dir.
func (o Options) lockableKeys(ephemeral bool) []string {
	keys := gateKeys(o.FailOn, o.Policy)
	if ephemeral {
		keys = append(keys, "state.dir", "cache.dir")
	}
	if o.Strict {
		keys = append(keys, "scan.strict")
	}
	if len(o.Exclude) > 0 {
		keys = append(keys, "scan.exclude")
	}
	if o.Packages != "" {
		keys = append(keys, o.packagesKey())
	}
	if o.CooldownDays > 0 {
		keys = append(keys, cooldown.DaysKey)
	}
	if o.Reach != "" {
		keys = append(keys, codeusage.ReachKey)
	}
	if len(o.Entrypoints) > 0 {
		keys = append(keys, codeusage.EntrypointsKey)
	}
	if o.EntrypointsOnly {
		keys = append(keys, codeusage.EntrypointsOnlyKey)
	}
	return keys
}

// packagesKey is the config key of --packages.
func (o Options) packagesKey() string {
	if o.Kind == report.ScanKindEndpoint {
		return "endpoint.packages"
	}
	return "scan.packages"
}

// gateKeys are the config keys of --fail-on and --policy, when set.
func gateKeys(failOn, policyFile string) []string {
	var keys []string
	if failOn != "" {
		keys = append(keys, "policy.fail_on")
	}
	if policyFile != "" {
		keys = append(keys, "policy.file")
	}
	return keys
}

// hashed are the options that change what a scan stores. A stopped scan
// continues only when they are the same.
type hashed struct {
	BaseRef   string   `json:"base_ref,omitempty"`
	Exclude   []string `json:"exclude,omitempty"`
	API       string   `json:"api"`
	Anonymous bool     `json:"anonymous"`
	Tenant    string   `json:"tenant,omitempty"`
	Enrichers []string `json:"enrichers,omitempty"`
	Packages  string   `json:"packages,omitempty"`
	// TrustActionsLock changes which workflows pull request mode reports.
	TrustActionsLock bool `json:"trust_actions_lock,omitempty"`
	// Reach changes the reach of each finding, so a stopped scan with
	// another level does not continue.
	Reach report.ReachLevel `json:"reach,omitempty"`
	// Budget changes which files a stopped analysis reads.
	Budget time.Duration `json:"budget,omitempty"`
	// The entry points change the call paths of each finding.
	Entrypoints     []string `json:"entrypoints,omitempty"`
	EntrypointsOnly bool     `json:"entrypoints_only,omitempty"`
	// The symbol options choose the bundle, so a stopped scan does not mix
	// the records of two bundles.
	SymbolsBundle string `json:"symbols_bundle,omitempty"`
	SymbolsPin    string `json:"symbols_pin,omitempty"`
	// The crypto profile and the rules version change the status of each
	// crypto asset.
	CryptoProfile string `json:"crypto_profile,omitempty"`
	CryptoRules   int    `json:"crypto_rules,omitempty"`
	// A stopped scan of another commit or branch does not continue,
	// because its header names that commit and that branch.
	GitRef string `json:"git_ref,omitempty"`
	GitSHA string `json:"git_sha,omitempty"`
}

// withCrypto adds the crypto profile and the rules version, when the scan
// has a profile.
func (h hashed) withCrypto(info *report.CryptoInfo) hashed {
	if info != nil {
		h.CryptoProfile, h.CryptoRules = info.Profile, info.RulesVersion
	}
	return h
}

// switchedEnrichers are the enrichers whose switch skips checks, in the
// order that the report names them.
var switchedEnrichers = []string{insights.Name, malysis.Name, actionrefs.Name}

// skippedFamilies are the words of a policy rule on the findings of the
// checks that need the data of each enricher: the families, the control
// ids and the package fields.
var skippedFamilies = map[string][]string{
	insights.Name:   {"vulnerability", "vulnerabilities", "license", "licenses", "hygiene", "reputation", "scorecard", "deprecated", "days_since_publish", "downloads", "cooldown"},
	malysis.Name:    {"malware"},
	actionrefs.Name: {"impostor"},
}

// skippedEnrichers returns the enrichers that the config turned off, so
// their checks did not run. The actionrefs switch counts only with a
// preset: a scan of origin/v2 with it off said nothing, and a default scan
// keeps that output.
func skippedEnrichers(cfg *config.Config, preset string) []string {
	var out []string
	for _, name := range switchedEnrichers {
		if name == actionrefs.Name && preset == "" {
			continue
		}
		if !builtin.Enabled(cfg, name) {
			out = append(out, name)
		}
	}
	return out
}

// skippedWarning says that a policy rule on the findings of the skipped
// checks matches nothing. It is "" when no rule names one of their
// families.
func skippedWarning(preset string, skipped []string, e *policy.Evaluator) string {
	var words []string
	for _, name := range skipped {
		words = append(words, skippedFamilies[name]...)
	}
	if len(words) == 0 || !e.RulesMention(words...) {
		return ""
	}
	who := "the config"
	if preset != "" {
		who = "the preset " + preset
	}
	return fmt.Sprintf("%s turns off the %s checks, so a policy rule on those findings matches nothing", who, overview.SkippedChecks(skipped))
}

// needsSafeDep reports a scan that calls SafeDep Cloud: a SafeDep
// enricher, the tenant policy, or the inventory sync of an endpoint audit
// that the cloud gate does not turn off. A scan that needs none makes no
// workload identity exchange.
func needsSafeDep(cfg *config.Config, kind report.ScanKind, link credentials.Link) bool {
	return builtin.Enabled(cfg, insights.Name) || builtin.Enabled(cfg, malysis.Name) || builtin.Enabled(cfg, tenantpolicy.Name) ||
		(kind == report.ScanKindEndpoint && builtin.Enabled(cfg, inventory.Name) && !link.Gate(toolcontract.UseCaseInventory).Off())
}

// CodeCryptoNoCode is the diagnostic code of a crypto profile in a scan
// with no code analysis.
const CodeCryptoNoCode = "crypto_no_code"

// CodeCryptoOff is the diagnostic code of a crypto profile with the crypto
// control off.
const CodeCryptoOff = "crypto_off"

// cryptoDiagnostics says that a crypto profile judged nothing: the scan has
// no code analysis, or the config turned off the crypto control. off is
// the profile of a control that is off, or nil.
func cryptoDiagnostics(info, off *report.CryptoInfo, code bool) []*report.Diagnostic {
	switch {
	case off != nil:
		return []*report.Diagnostic{{
			Level: report.DiagnosticWarning, Code: CodeCryptoOff, Component: cryptoctl.Name,
			Message: fmt.Sprintf("the config sets the crypto profile %s, and plugins.crypto.enabled is false, so the scan judges no crypto use", off.Profile),
		}}
	case info == nil || code:
		return nil
	}
	return []*report.Diagnostic{{
		Level: report.DiagnosticWarning, Code: CodeCryptoNoCode, Component: cryptoctl.Name,
		Message: fmt.Sprintf("the crypto profile %s needs the code analysis, and this scan has none", info.Profile),
	}}
}

// Scan runs a scan, writes the report to its destinations and returns the
// error that sets the exit code: nil, a failed gate, a stop on a signal or
// a runtime error.
func Scan(ctx context.Context, a *app.App, o Options) error {
	if o.Preset != "" {
		if _, err := config.PresetFor(cmp.Or(o.Kind, report.ScanKindScan), o.Preset); err != nil {
			return err
		}
	}
	rt, err := a.Config(app.ConfigOptions{StateDir: o.State.StateDir, CacheDir: o.State.CacheDir, Preset: o.Preset})
	if err != nil {
		return err
	}
	cfg := rt.Config
	for _, w := range rt.Warnings {
		tui.Warning("%s", w)
	}
	ephemeral := o.State.EphemeralFrom(a.LookupEnv)
	if err := rt.RefuseLocked(o.lockableKeys(ephemeral)...); err != nil {
		return err
	}

	gate, err := policy.ResolveSettings(o.FailOn, o.Policy, cfg.Policy)
	if err != nil {
		return err
	}
	outs, err := Outputs(cfg, a.Globals.Output, o.Reports, nil)
	if err != nil {
		return err
	}
	packages, err := packagesOf(o, cfg)
	if err != nil {
		return err
	}
	if o.CooldownDays < 0 {
		return app.UsageError("--cooldown-days must be 1 or more", "Set the number of days, for example --cooldown-days 7.")
	}
	cl, err := OpenCloud(cfg, credentials.LoadLink())
	if err != nil {
		return err
	}
	creds := cl.Creds
	if creds.Warning != "" {
		tui.Warning("%s", creds.Warning)
	}
	defer RevokeWorkload(ctx, creds)
	var src plugin.Source
	if o.Source != nil {
		src = o.Source(cfg, packages)
	} else if src, err = sources.New(o.Target, sources.Options{Tokens: github.DefaultProvider()}); err != nil {
		return err
	}
	pol, err := policySource(ctx, o.Target, o.BaseRef, gate.File, rt)
	if err != nil {
		return err
	}
	var co checkout
	if o.Source == nil {
		co = readCheckout(o.Target, os.Getenv)
	}
	if err := bindCloudReport(outs, cl, cmp.Or(o.Kind, report.ScanKindScan), co.origin); err != nil {
		return err
	}
	evaluator, err := newEvaluator(ctx, cfg, gate.FailOn, pol.Source)
	if err != nil {
		return err
	}
	configError := func(err error) error {
		return app.UsageError(err.Error(), "Fix the option in the config file.")
	}
	trustLock, err := TrustsActionsLock(rt, os.Getenv)
	if err != nil {
		return err
	}
	ctrls, err := controls.Build(settingsOf(rt, o.CooldownDays, trustLock))
	if err != nil {
		return configError(err)
	}
	refs, err := actionRefs(cfg)
	if err != nil {
		return configError(err)
	}
	code, err := codeAnalysisOf(cfg, o)
	if err != nil {
		return err
	}
	cryptoProfile, err := cryptoctl.ProfileOf(plugin.MapConfig(cfg.PluginOptions(cryptoctl.Name)))
	if err != nil {
		return configError(err)
	}
	var cryptoOff *report.CryptoInfo
	if !builtin.Enabled(cfg, cryptoctl.Name) {
		cryptoOff, cryptoProfile = cryptoctl.Info(cryptoProfile), nil
	}
	cryptoInfo := cryptoctl.Info(cryptoProfile)
	skipped := skippedEnrichers(cfg, o.Preset)
	if w := skippedWarning(o.Preset, skipped, evaluator); w != "" {
		tui.Warning("%s", w)
	}

	dirs, err := state.PrepareDirs(state.DirRequest{Dirs: rt.Dirs, Ephemeral: ephemeral})
	if err != nil {
		return err
	}
	if dirs.Warning != "" {
		tui.Warning("%s", dirs.Warning)
	}
	return withState(ctx, dirs, cfg.Cache.Enabled, func(store *state.Store, cache *state.Cache) error {
		codeOpts, err := code.options(o, cache, dirs.Cache)
		if err != nil {
			return err
		}
		if codeOpts != nil {
			codeOpts.Crypto = cryptoProfile
		}
		ttl, err := cfg.Cache.TTL.Value()
		if err != nil {
			return app.UsageError("cache.ttl: "+err.Error(), "Set a duration such as 24h or 7d.")
		}
		var credDiags []*report.Diagnostic
		if needsSafeDep(cfg, o.Kind, cl.Link) || cloudReport(outs) != nil {
			if credDiags, err = exchangeDiagnostics(ctx, creds); err != nil {
				return err
			}
		}
		enrich := cl.Enrichers(cfg)
		enrich.Workers, enrich.TTL, enrich.CodeUsage, enrich.ActionRefs = cfg.Scan.Concurrency, ttl, codeOpts, refs
		set, err := enrichers.Build(enrich)
		if err != nil {
			return err
		}
		defer closeWarn("the enrichment connections", set.Close)

		within, err := cfg.State.ContinueWithin.Value()
		if err != nil {
			return app.UsageError("state.continue_within: "+err.Error(), "Set a duration such as 24h.")
		}
		exclude := append(append([]string{}, cfg.Scan.Exclude...), o.Exclude...)
		hash, err := state.OptionsHash(hashed{
			BaseRef: o.BaseRef, Exclude: exclude, API: cl.APIURL, Anonymous: creds.Anonymous(),
			Tenant: creds.TenantDomain(), Enrichers: enricherIDs(set), Packages: string(packages), TrustActionsLock: trustLock, Reach: code.reach.Level, Budget: code.budget,
			Entrypoints: code.config.Entrypoints, EntrypointsOnly: code.config.EntrypointsOnly,
			SymbolsBundle: code.config.SymbolsBundle, SymbolsPin: code.config.SymbolsPin, GitRef: co.head.Ref, GitSHA: co.head.SHA,
		}.withCrypto(cryptoInfo))
		if err != nil {
			return err
		}
		kind, mode := o.Kind, report.ScanModeFull
		if kind == "" {
			kind = report.ScanKindScan
		}
		if o.BaseRef != "" {
			mode = report.ScanModeDelta
		}
		banner.Print(version.Version())
		v := view.NewScan(view.Options{Target: git.Redact(o.Target), BaseRef: o.BaseRef, Kind: kind, Animate: animate()})
		eo := engine.Options{
			Store: store, Cache: cache, NoCacheRead: o.NoCache, Source: src,
			Extractors: func(k plugin.ArtifactKind) ([]plugin.Extractor, error) {
				return extractors.For(packagesFor(packages, k))
			},
			Enrichers: enricherSpecs(set), Controls: engineControls(ctrls), Exclude: exclude,
			Kind: kind, Mode: mode, BaseRef: o.BaseRef, OptionsHash: hash, VetVersion: version.Version(), TrustActionsLock: trustLock,
			GitRef: co.head.Ref, GitSHA: co.head.SHA, OriginURL: co.origin, RepoPath: co.head.RepoPath, CI: co.ci,
			Resume: o.Resume, Fresh: o.Fresh, ContinueWithin: within, Strict: o.Strict || cfg.Scan.Strict,
			Diagnostics: append(append(pol.diagnostics(), credDiags...), cryptoDiagnostics(cryptoInfo, cryptoOff, code.on)...),
			BatchSize:   100, Observer: v, Opened: notContinued, Reach: code.reach, Crypto: cryptoInfo, Preset: o.Preset, Skipped: skipped,
			Finalize: func(ctx context.Context, s *state.Scan) (report.Gate, error) {
				if err := syncInventory(ctx, cfg, cl, store, s, dirs.Ephemeral); err != nil {
					return report.Gate{}, err
				}
				g, err := evaluator.Finalize(ctx, s)
				g.PolicyChanged = pol.Changed
				return g, err
			},
		}
		res, runErr := engine.Run(ctx, eo)
		v.Stop()
		if res == nil {
			return runErr
		}
		defer closeWarn("the scan file", res.Scan.Close)
		defer applyRetention(ctx, cfg, store, cache)
		if res.Entry.Status == state.StatusInterrupted {
			tui.Warning("Saved the progress of scan %s. Run vet scan again to continue it.", res.Entry.ID)
		}
		if res.Entry.Status != state.StatusCompleted {
			return runErr
		}
		renderErr := Render(ctx, res.Scan, v, outs)
		if res.Installed != "" && packages == "" && o.BaseRef == "" {
			tui.Info("The installed packages in %s are not in the scan. Scan with --packages all to check them too.", res.Installed)
		}
		return outcome(renderErr, runErr)
	})
}

// outcome joins the error of the report and the error of the scan. A gate
// on a scan with a --strict diagnostic ran on incomplete data, so the
// strict error wins and exits with code 3. Render already printed the gate.
func outcome(renderErr, runErr error) error {
	strict := strictError(runErr)
	if strict != nil && errors.Is(renderErr, app.ErrGateFailed) {
		renderErr = nil
	}
	return errors.Join(renderErr, strict)
}

// CodeStrict is the error code of a scan that --strict fails. The command
// exits with code 3.
const CodeStrict = "scan_strict_diagnostic"

func strictError(err error) error {
	if !errors.Is(err, engine.ErrStrict) {
		return err
	}
	return usefulerror.NewUsefulError().WithCode(CodeStrict).
		WithHumanError("--strict: the scan has a diagnostic").
		WithHelp("The diagnostics above name the cause. Fix it, or scan without --strict to fail open.").
		WithMsg(err.Error())
}

// Render prints the stderr summary of a completed scan, writes the report
// to the destinations, and returns app.ErrGateFailed for a failed gate. A
// failed required publish wins over the gate, so the command exits with
// code 3: the report did not reach the place that the run must fill.
func Render(ctx context.Context, r plugin.Report, v *view.Scan, outs []engine.Output) error {
	s, err := overview.Read(ctx, r)
	if err != nil {
		return err
	}
	var files []string
	for _, o := range outs {
		if o.Path != "" {
			files = append(files, o.Path)
		}
	}
	v.Report(files)
	if err := engine.WriteOutputs(ctx, r, outs, output.Stdout()); err != nil {
		return err
	}
	pubErr := publish(ctx, r, outs)
	v.Finish(r.Header(), r.Trailer(), s)
	if pubErr != nil {
		return pubErr
	}
	if r.Trailer().Gate.Outcome == report.GateFail {
		return app.ErrGateFailed
	}
	return nil
}

// requirer is a publisher that an option can make required.
type requirer interface {
	Required() bool
}

// publish runs each sink that publishes the report itself. A failure is a
// warning that keeps the exit code of the gate. It returns the failure of
// a required publisher instead.
func publish(ctx context.Context, r plugin.Report, outs []engine.Output) error {
	var errs []error
	for _, o := range outs {
		p, ok := o.Sink.(plugin.Publisher)
		if !o.Publish || !ok {
			continue
		}
		where, err := p.Publish(ctx, r)
		if where != "" {
			tui.Info("vet published the %s report to %s", o.Format, where)
		}
		if err == nil {
			continue
		}
		// A signal cancels ctx. As a warning, the failure would let the run
		// exit 0 after the signal.
		if req, ok := p.(requirer); (ok && req.Required()) || ctx.Err() != nil {
			errs = append(errs, fmt.Errorf("--report %s: %w", o.Format, err))
			continue
		}
		tui.Warning("--report %s: %v", o.Format, err)
	}
	return errors.Join(errs...)
}

// Outputs builds the destinations of -o and --report. The options of a
// format come from plugins.<format>.options, then from extra, which holds
// the options that a flag sets.
func Outputs(cfg *config.Config, out string, reports []string, extra map[string]map[string]any) ([]engine.Output, error) {
	reg := sinks.Builtin()
	dests, err := reg.Destinations(out, reports, output.CurrentMode())
	if err != nil {
		return nil, err
	}
	outs := make([]engine.Output, 0, len(dests))
	for _, d := range dests {
		opts := map[string]any{}
		for k, v := range cfg.PluginOptions(d.Format) {
			opts[k] = v
		}
		for k, v := range extra[d.Format] {
			opts[k] = v
		}
		s, err := reg.New(d.Format, plugin.MapConfig(opts))
		if _, ok := usefulerror.AsUsefulError(err); ok {
			return nil, err
		}
		if err != nil {
			return nil, app.UsageError(err.Error(), "Fix the option in the config file.")
		}
		// stderr decides the messaging mode. A file or a pipe gets plain
		// text, even when stderr is a rich terminal.
		s = sinks.WithMode(s, output.DataMode(d.Stdout()))
		outs = append(outs, engine.Output{Format: d.Format, Path: d.Path, Publish: d.Publish, Sink: s})
	}
	return outs, nil
}

// codeAnalysis is the code analysis of a scan and its reach.
type codeAnalysis struct {
	on     bool
	budget time.Duration
	reach  report.ReachInfo
	config codeusage.Config
}

// codeAnalysisOf reads plugins.codeusage and --reach. Code analysis is on
// by default. A build with no CGO turns the default off with no
// diagnostic. A config that turns it on there gets the diagnostic of the
// enricher.
func codeAnalysisOf(cfg *config.Config, o Options) (codeAnalysis, error) {
	set, err := codeusage.ParseSettings(plugin.MapConfig(cfg.PluginOptions(codeusage.Name)))
	if err != nil {
		return codeAnalysis{}, app.UsageError("plugins."+codeusage.Name+".options: "+err.Error(), "Fix the option in the config file.")
	}
	if o.Reach != "" {
		if set.Reach, err = report.ParseReachLevel(o.Reach); err != nil {
			return codeAnalysis{}, app.UsageError("--reach: "+err.Error(), "Use --reach off, import or function.")
		}
	}
	for _, ep := range o.Entrypoints {
		if _, _, err := codeusage.ParseEntrypoint(ep); err != nil {
			return codeAnalysis{}, app.UsageError("--entrypoint: "+err.Error(), "Name an entry point as cmd/app/main.go:main.")
		}
	}
	set.Entrypoints = append(slices.Clone(set.Entrypoints), o.Entrypoints...)
	set.EntrypointsOnly = set.EntrypointsOnly || o.EntrypointsOnly
	if set.EntrypointsOnly && len(set.Entrypoints) == 0 {
		return codeAnalysis{}, app.UsageError("entrypoints_only needs at least one entry point",
			"Add --entrypoint cmd/app/main.go:main, or set plugins.codeusage.options.entrypoints.")
	}
	// An entry point only starts a call graph search. At another level it
	// would change nothing, and a user would think the scan used it.
	if len(set.Entrypoints) > 0 && set.Reach != report.ReachFunction {
		return codeAnalysis{}, app.UsageError("an entry point needs the function reach level",
			"Add --reach function, or set plugins.codeusage.options.reach to function.")
	}
	c := codeAnalysis{on: o.Source == nil && builtin.Enabled(cfg, codeusage.Name), budget: set.Budget, reach: report.ReachInfo{Level: set.Reach}, config: set}
	// A build with no CGO has codeusage off by default. The report says that
	// the build cannot analyze code, not that the user turned it off. An
	// explicit enabled: true runs it and records a diagnostic.
	_, explicit := cfg.PluginSwitch(codeusage.Name)
	switch {
	case o.Source == nil && !explicit && !codeusage.Available():
		c.reach.Status = report.ReachUnavailable
	case !c.on:
		c.reach = report.ReachInfo{Level: report.ReachOff}
	}
	return c, nil
}

// options returns the options of the codeusage enricher, or nil when the
// code analysis is off. The function level reads the symbol data, which
// the SDK keeps in the cache directory.
func (c codeAnalysis) options(o Options, cache *state.Cache, cacheDir string) (*codeusage.Options, error) {
	if !c.on {
		return nil, nil
	}
	opts := &codeusage.Options{
		BaseRef: o.BaseRef, Cache: cacheFile(cache), Budget: c.budget,
		Entrypoints: c.config.Entrypoints, EntrypointsOnly: c.config.EntrypointsOnly,
	}
	if c.reach.Level != report.ReachFunction {
		return opts, nil
	}
	src, err := symbols.NewPublic(symbols.Options{
		CacheDir: cacheDir, Update: c.config.SymbolsUpdate, LocalBundle: c.config.SymbolsBundle, Pin: c.config.SymbolsPin,
	})
	if err != nil {
		return nil, app.UsageError("plugins."+codeusage.Name+".options: "+err.Error(), "Fix symbols_pin or symbols_bundle in the config file.")
	}
	opts.Symbols = src
	return opts, nil
}

// actionRefs builds the actionrefs enricher, or nil when the config turns
// it off.
func actionRefs(cfg *config.Config) (*actionrefs.Enricher, error) {
	if !builtin.Enabled(cfg, actionrefs.Name) {
		return nil, nil
	}
	return actionrefs.New(plugin.MapConfig(cfg.PluginOptions(actionrefs.Name)), github.DefaultProvider(), cfg.GitHub.APIURL)
}

// CodeInventorySync is the diagnostic code of an inventory sync that did
// not reach SafeDep Cloud.
const CodeInventorySync = "inventory_sync_unavailable"

// syncInventory sends the inventory of an endpoint audit to SafeDep Cloud
// when the run has credentials, unless plugins.cloud-inventory or the cloud
// gate turns it off. A sync that does not reach SafeDep Cloud is a
// diagnostic, and its events wait in the log of the state directory.
func syncInventory(ctx context.Context, cfg *config.Config, cl *Cloud, store *state.Store, s *state.Scan, ephemeral bool) error {
	h := s.Header()
	if h == nil || h.Scan.Kind != report.ScanKindEndpoint || !builtin.Enabled(cfg, inventory.Name) {
		return nil
	}
	opts, err := inventory.Decode(plugin.MapConfig(cfg.PluginOptions(inventory.Name)))
	if err != nil {
		return app.UsageError(fmt.Sprintf("plugins.%s.options: %v", inventory.Name, err), "Fix the option in the config file.")
	}
	if !inventoryLinked(cl.Link, cl.Creds) {
		return nil
	}
	_, err = cl.Link.Target(cl.Creds)
	if mismatch, ok := credentials.TenantMismatch(err); ok {
		tui.Warning("vet does not send the inventory to SafeDep Cloud, because %s. Log in to the tenant of the file to send it.", escape.Line(mismatch))
		return nil
	}
	if err == nil {
		var audit inventory.Audit
		audit, err = inventory.ReadAudit(ctx, s, h.Scan.ID)
		if err != nil {
			return err
		}
		err = sendInventory(ctx, cl, environment.Detect(), store, opts, audit, ephemeral)
	}
	if err != nil {
		return s.AddDiagnostic(ctx, &report.Diagnostic{
			Level: report.DiagnosticWarning, Code: CodeInventorySync, Component: inventory.Name,
			Message: err.Error(),
			Count:   1,
		})
	}
	return nil
}

// inventoryLinked reports whether the inventory sync can run: the cloud
// gate is not off, and the run has credentials that SafeDep Cloud did not
// refuse. Otherwise it prints why vet keeps the inventory in the local
// report. The gate turns off only the inventory sync. The package lookups
// and the tenant policy stay on.
func inventoryLinked(link credentials.Link, creds *credentials.Result) bool {
	if g := link.Gate(toolcontract.UseCaseInventory); g.Off() {
		if g.Invalid() {
			tui.Warning("vet does not send the inventory to SafeDep Cloud, because %s", escape.Line(g.Reason()))
		} else {
			tui.Info("vet does not send the inventory to SafeDep Cloud, because %s", escape.Line(g.Reason()))
		}
		return false
	}
	if creds.Anonymous() {
		tui.Info("vet keeps the inventory in the local report. Run vet auth login to send it to SafeDep Cloud.")
		return false
	}
	// The diagnostic of the failed exchange already tells the user.
	return !creds.Refused()
}

func sendInventory(ctx context.Context, cl *Cloud, env *environment.Environment, store *state.Store, opts inventory.Options, audit inventory.Audit, ephemeral bool) (err error) {
	syncer, err := inventory.Open(opts, cl.APIURL, cl.Creds, env, store.StateDir(), version.Version(), ephemeral)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, syncer.Close()) }()
	if err := syncer.Sync(ctx, audit); err != nil {
		return err
	}
	if n := syncer.Waiting(); n > 0 {
		tui.Info("%d events of the inventory wait in the sync log. vet sends them on the next audit.", n)
	}
	return nil
}

// newEvaluator builds the evaluator of the --fail-on value, the policy
// file source, when not nil, and the tenant policy.
func newEvaluator(ctx context.Context, cfg *config.Config, failOn report.FailOn, policyFile plugin.PolicySource) (*policy.Evaluator, error) {
	var srcs []plugin.PolicySource
	if policyFile != nil {
		srcs = append(srcs, policyFile)
	}
	if builtin.Enabled(cfg, tenantpolicy.Name) {
		src, err := tenantpolicy.New(plugin.MapConfig(cfg.PluginOptions(tenantpolicy.Name)))
		if err != nil {
			return nil, app.UsageError(fmt.Sprintf("plugins.%s.options: %v", tenantpolicy.Name, err), "Fix the option in the config file.")
		}
		srcs = append(srcs, src)
	}
	return policy.NewFromSources(ctx, policy.Options{FailOn: failOn}, srcs...)
}

func withState(ctx context.Context, dirs *state.Dirs, useCache bool, fn func(*state.Store, *state.Cache) error) (err error) {
	defer func() { err = errors.Join(err, dirs.Close()) }()
	store, err := state.Open(ctx, state.Options{StateDir: dirs.State, CacheDir: dirs.Cache})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	var cache *state.Cache
	if useCache {
		if cache, err = state.OpenCache(ctx, dirs.Cache); err != nil {
			return err
		}
		defer func() { err = errors.Join(err, cache.Close()) }()
	}
	return fn(store, cache)
}

// enricherIDs names each enabled enricher with its version. A stopped scan
// with another set has rows that this run would not write.
func enricherIDs(set *enrichers.Set) []string {
	out := make([]string, 0, len(set.Specs))
	for _, s := range set.Specs {
		out = append(out, s.Name+"@"+s.Version)
	}
	return out
}

func enricherSpecs(set *enrichers.Set) []engine.Enricher {
	out := make([]engine.Enricher, 0, len(set.Specs))
	for _, s := range set.Specs {
		out = append(out, engine.Enricher{
			Name: s.Name, Version: s.Version, TTL: s.TTL, Plugin: s.Plugin,
			Prior: s.Name == insights.Name, Local: s.Local, Keep: s.Keep, Whole: s.Whole,
		})
	}
	return out
}

func engineControls(cs []controls.Control) []engine.Control {
	out := make([]engine.Control, 0, len(cs))
	for _, c := range cs {
		out = append(out, engine.Control{ID: c.Name, Plugin: c.Plugin})
	}
	return out
}

// pluginSettings applies the flags that map to a plugin option over the
// config (decisions P7).
type pluginSettings struct {
	cfg       *config.Config
	origins   *config.Origins
	overrides map[string]map[string]override
}

// override is the value of a flag that sets a plugin option.
type override struct {
	value  any
	origin config.Origin
}

// settingsOf returns the plugin settings of the config, with the options
// that a flag or the runner sets.
func settingsOf(rt *config.Runtime, days int, trustLock bool) pluginSettings {
	s := pluginSettings{cfg: rt.Config, origins: rt.Origins, overrides: map[string]map[string]override{}}
	if days > 0 {
		s.overrides[cooldown.Name] = map[string]override{"days": {value: days, origin: config.Origin{Layer: config.LayerFlag, Source: "--cooldown-days"}}}
	}
	key := workflow.OptionTrustActionsLock
	s.overrides[workflow.Name] = map[string]override{key: {value: trustLock, origin: rt.Origins.Of("plugins." + workflow.Name + ".options." + key)}}
	return s
}

// ActionsLockEnforced reports whether GitHub enforces the GitHub Actions
// lockfile of the target, from the GitHub API that vet uses. A GitHub
// Actions run on GitHub Enterprise Server sets GITHUB_API_URL to that
// server, so vet reads it when github.api_url has its default.
func ActionsLockEnforced(rt *config.Runtime, getenv func(string) string) bool {
	api := rt.Config.GitHub.APIURL
	if env := getenv("GITHUB_API_URL"); getenv("GITHUB_ACTIONS") == "true" && env != "" && rt.Origins.Of("github.api_url").Layer == config.LayerDefault {
		api = env
	}
	return actionslock.Enforced(api)
}

// FixLeavesActionsLock reports whether a fix leaves the files that the
// GitHub Actions lockfile lists. A new commit SHA in such a file has no
// lockfile entry, and GitHub fails the run where it enforces the lockfile.
// The fix also leaves them when the config trusts the lockfile.
func FixLeavesActionsLock(rt *config.Runtime, getenv func(string) string) (bool, error) {
	trust, err := TrustsActionsLock(rt, getenv)
	if err != nil {
		return false, err
	}
	return trust || ActionsLockEnforced(rt, getenv), nil
}

// TrustsActionsLock reports whether vet trusts the GitHub Actions lockfile.
// plugins.workflow.options.trust_actions_lock decides. With no value, vet
// trusts the lockfile where GitHub enforces it.
func TrustsActionsLock(rt *config.Runtime, getenv func(string) string) (bool, error) {
	v, err := workflow.TrustOption(rt.Config.PluginOptions(workflow.Name))
	if err != nil {
		return false, app.UsageError(fmt.Sprintf("plugins.%s.options.%s is not true or false", workflow.Name, workflow.OptionTrustActionsLock),
			"Fix the option in the config file. vet config validate checks it.")
	}
	if v == nil {
		return ActionsLockEnforced(rt, getenv), nil
	}
	return *v, nil
}

// PluginOrigin names the flag or the config layer that sets an option.
func (s pluginSettings) PluginOrigin(name, key string) string {
	if o, ok := s.overrides[name][key]; ok {
		return o.origin.Short()
	}
	return s.origins.Of("plugins." + name + ".options." + key).Short()
}

func (s pluginSettings) PluginEnabled(name string) bool {
	return builtin.Enabled(s.cfg, name)
}

func (s pluginSettings) PluginOptions(name string) map[string]any {
	out := map[string]any{}
	for k, v := range s.cfg.PluginOptions(name) {
		out[k] = v
	}
	for k, o := range s.overrides[name] {
		out[k] = o.value
	}
	return out
}

var reasonText = map[state.Reason]string{
	state.ReasonFresh:          "--fresh is set",
	state.ReasonOptionsChanged: "the scan options changed",
	state.ReasonVersionChanged: "the vet version changed",
	state.ReasonFileMissing:    "its scan file is missing",
	state.ReasonTooOld:         "it stopped more than state.continue_within ago. --resume continues it",
	state.ReasonLive:           "another vet process runs it",
}

func notContinued(res *engine.Result) {
	switch {
	case res.Continued:
		tui.Info("vet continued scan %s from where it stopped.", res.Entry.ID)
	case res.NotContinued != nil && res.NotContinued.Stopped != nil:
		tui.Info("Started a new scan. vet did not continue scan %s, because %s.",
			res.NotContinued.Stopped.ID, reasonText[res.NotContinued.Reason])
	}
}

// RetentionOf returns the retention rules of the config.
func RetentionOf(cfg *config.Config) (state.Retention, error) {
	r := cfg.State.Retention
	interrupted, err := r.Interrupted.Value()
	if err != nil {
		return state.Retention{}, app.UsageError("state.retention.interrupted: "+err.Error(), "Set a duration such as 7d.")
	}
	size, err := r.MaxSize.Bytes()
	if err != nil {
		return state.Retention{}, app.UsageError("state.retention.max_size: "+err.Error(), "Set a size such as 2GB.")
	}
	return state.Retention{PerTarget: r.PerTarget, Interrupted: interrupted, MaxSize: size}, nil
}

// applyRetention deletes the old scans and the expired cache entries at the
// end of a scan. It says nothing unless -v is set (scan state design,
// section 6). A failure is a warning, because the scan is complete. A
// signal skips it: the user asked vet to stop, and the next scan applies it.
func applyRetention(ctx context.Context, cfg *config.Config, store *state.Store, cache *state.Cache) {
	if ctx.Err() != nil {
		return
	}
	r, err := RetentionOf(cfg)
	if err != nil {
		tui.Warning("retention: %v", err)
		return
	}
	deleted, err := store.ApplyRetention(ctx, r, time.Now())
	if err != nil {
		tui.Warning("retention: %v", err)
	}
	for _, e := range deleted {
		tui.Faint("Retention deleted scan %s of %s", e.ID, e.TargetKey)
	}
	if cache == nil {
		return
	}
	n, err := cache.Prune(ctx)
	if err != nil {
		tui.Warning("retention: %v", err)
		return
	}
	indexed, err := codeusage.PruneIndex(ctx, cache.FileManager(), time.Now())
	if err != nil {
		tui.Warning("retention: %v", err)
	}
	if n += int64(indexed); n > 0 {
		tui.Faint("Retention deleted %d expired cache entries.", n)
	}
}

// cacheFile returns the manager of cache.db, or nil with no cache. A nil
// *state.Cache must not become a non-nil interface.
func cacheFile(cache *state.Cache) localdb.Manager {
	if cache == nil {
		return nil
	}
	return cache.FileManager()
}

func animate() bool {
	return output.CurrentMode() == output.Rich && term.IsTerminal(int(os.Stderr.Fd()))
}

func closeWarn(what string, fn func() error) {
	if err := fn(); err != nil {
		tui.Warning("close %s: %v", what, err)
	}
}
