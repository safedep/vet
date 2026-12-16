// Package doctor holds the "vet doctor" command.
package doctor

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/localdb"
	"github.com/safedep/dry/usefulerror"
	"github.com/spf13/cobra"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/config"
	"github.com/safedep/vet/v2/internal/config/appdir"
	"github.com/safedep/vet/v2/internal/credentials"
	"github.com/safedep/vet/v2/internal/github"
	"github.com/safedep/vet/v2/internal/plugins/builtin"
	"github.com/safedep/vet/v2/internal/plugins/enrichers"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/insights"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/malysis"
	"github.com/safedep/vet/v2/internal/runner"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/internal/tui"
	"github.com/safedep/vet/v2/internal/tui/banner"
	"github.com/safedep/vet/v2/internal/tui/checklist"
	"github.com/safedep/vet/v2/internal/tui/escape"
	"github.com/safedep/vet/v2/internal/tui/humanize"
	"github.com/safedep/vet/v2/internal/version"
)

// Status is the result of a check.
type Status string

const (
	Pass Status = "pass"
	Warn Status = "warn"
	Fail Status = "fail"
)

func (s Status) item() checklist.Status {
	switch s {
	case Fail:
		return checklist.Fail
	case Warn:
		return checklist.Warn
	default:
		return checklist.Pass
	}
}

// Check is one check of "vet doctor". The id is stable.
type Check struct {
	ID      string `json:"id"`
	Status  Status `json:"status"`
	Message string `json:"message"`
	Fix     string `json:"fix,omitempty"`
}

const probeTimeout = 5 * time.Second

// New returns the "vet doctor" command.
func New(a *app.App) *cobra.Command {
	var fix bool
	var f state.Flags
	c := &cobra.Command{
		Use:   "doctor",
		Short: "Check the state, the config, the credentials and the endpoints",
		Long: `Check that vet can work: the version, the state directory, its file system
and its scans, the config file, the SafeDep credentials, and the SafeDep
Insights and Threat Intel endpoints. Each check has a stable id, a status (pass, warn or
fail), a message and a fix. vet exits 1 when a check fails.

--fix repairs the state: it marks a scan whose process stopped as
interrupted, adds index entries for scan files that have none, removes
entries whose file is gone, sets the directory mode to 0700 and applies
the retention rules over the size limit. It never deletes a completed
scan.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			checks := run(cmd.Context(), a, f, fix)
			p, err := a.Printer()
			if err != nil {
				return err
			}
			items := make([]checklist.Item, 0, len(checks))
			failed := false
			for _, c := range checks {
				items = append(items, checklist.Item{Status: c.Status.item(), Name: c.ID, Text: escape.Line(c.Message), Fix: escape.Line(c.Fix)})
				failed = failed || c.Status == Fail
			}
			if err := p.PrintText(checks, checklist.Lines(p.Mode(), items)...); err != nil {
				return err
			}
			if failed {
				tui.Error("A check failed.")
				return app.ErrCheckFailed
			}
			return nil
		},
	}
	c.Flags().BoolVar(&fix, "fix", false, "Repair the state")
	c.Flags().StringVar(&f.StateDir, "state-dir", "", "Directory of the scan index and the scan files")
	c.Flags().StringVar(&f.CacheDir, "cache-dir", "", "Directory of the enrichment cache")
	return c
}

func run(ctx context.Context, a *app.App, f state.Flags, fix bool) []Check {
	checks := []Check{{ID: "vet.version", Status: Pass, Message: "vet " + banner.DisplayVersion(version.Version())}}
	rt, err := a.Config(app.ConfigOptions{StateDir: f.StateDir, CacheDir: f.CacheDir})
	if err != nil {
		return append(checks, Check{ID: "config.load", Status: Fail, Message: err.Error(), Fix: "vet config validate"})
	}
	checks = append(checks, configCheck(rt.Loaded))
	checks = append(checks, latestRelease(ctx, rt.Config))
	checks = append(checks, githubTokenCheck(ctx, github.DefaultProvider()))
	checks = append(checks, installChecks(rt.Config)...)
	checks = append(checks, stateChecks(ctx, rt, fix)...)
	checks = append(checks, symbolDataCheck(ctx, a, f))
	return append(checks, cloudChecks(ctx, rt.Config, credentials.LoadLink())...)
}

// cloudChecks checks the credentials, the workload identity exchange and the
// SafeDep endpoints with the link of the machine, as a scan calls them.
func cloudChecks(ctx context.Context, cfg *config.Config, link credentials.Link) []Check {
	cl, credCheck := credentialCheck(cfg, link)
	checks := []Check{credCheck}
	if cl == nil {
		return checks
	}
	if c, ok := exchangeCheck(ctx, cl.Creds); ok {
		checks = append(checks, c)
	}
	// After a failed exchange the probes only repeat its error.
	if !cl.Creds.Refused() {
		checks = append(checks, endpointChecks(ctx, cfg, cl)...)
	}
	runner.RevokeWorkload(ctx, cl.Creds)
	return checks
}

func configCheck(l *config.Loaded) Check {
	c := Check{ID: "config.file", Status: Pass, Message: "no config file, the defaults apply"}
	if l.File != "" {
		c.Message = l.File + " is valid"
	}
	if len(l.UnknownKeys) > 0 {
		c.Status, c.Message, c.Fix = Warn, fmt.Sprintf("%s has unknown keys: %s", l.File, strings.Join(l.UnknownKeys, ", ")), "vet config validate"
	}
	return c
}

func latestRelease(ctx context.Context, cfg *config.Config) Check {
	if devBuild(version.Version()) {
		return releaseCheck(nil, version.Version(), time.Now())
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	client, err := github.NewClient(ctx, nil, cfg.GitHub.APIURL, &http.Client{Timeout: probeTimeout})
	if err != nil {
		return Check{ID: "vet.release", Status: Warn, Message: "vet could not check the latest release: " + err.Error()}
	}
	releases, err := github.ListReleases(ctx, client, "safedep", "vet")
	if err != nil {
		return Check{ID: "vet.release", Status: Warn, Message: "vet could not check the latest release: " + err.Error()}
	}
	return releaseCheck(releases, version.Version(), time.Now())
}

// releaseCheck compares this vet with the newest release of its major
// version. A pre-release build compares with the pre-releases too, so an
// alpha build of v2 learns about a newer alpha and never about v1. A build
// with no version or a pseudo-version is a development build, and passes.
func releaseCheck(releases []github.Release, current string, now time.Time) Check {
	shown := banner.DisplayVersion(current)
	if devBuild(current) {
		return Check{ID: "vet.release", Status: Pass, Message: "vet " + shown + " is a development build"}
	}
	cur := github.SemverOf(current)
	newest, ok := github.Choice{Major: semver.Major(cur), Prerelease: semver.Prerelease(cur) != "", Now: now}.Newest(releases)
	if !ok {
		return Check{ID: "vet.release", Status: Pass, Message: "vet " + shown + " has no newer release"}
	}
	switch c := semver.Compare(github.SemverOf(newest.Tag), cur); {
	case c > 0:
		return Check{ID: "vet.release", Status: Warn, Message: "the newest release is " + newest.Tag + ", this is " + shown, Fix: "Upgrade vet."}
	case c < 0:
		return Check{ID: "vet.release", Status: Pass, Message: "vet " + shown + " is newer than the newest release " + newest.Tag}
	}
	return Check{ID: "vet.release", Status: Pass, Message: "vet " + shown + " is the newest release"}
}

// devBuild reports a build with no version or with a pseudo-version.
func devBuild(current string) bool {
	cur := github.SemverOf(current)
	return cur == "" || module.IsPseudoVersion(cur)
}

func stateChecks(ctx context.Context, rt *config.Runtime, fix bool) []Check {
	dir := rt.Dirs.State
	var out []Check
	if err := appdir.Ensure(dir); err != nil {
		return append(out, Check{ID: "state.dir", Status: Fail, Message: err.Error(), Fix: "Set --state-dir to a writable directory, or use --ephemeral."})
	}
	out = append(out, Check{ID: "state.dir", Status: Pass, Message: dir + " is writable"})
	if err := localdb.CheckLocalFilesystem(dir); err != nil {
		return append(out, Check{ID: "state.filesystem", Status: Fail, Message: err.Error(), Fix: "Set --state-dir to a local directory, or use --ephemeral."})
	}
	out = append(out, Check{ID: "state.filesystem", Status: Pass, Message: dir + " is on a local file system"})

	s, err := state.Open(ctx, state.Options{StateDir: dir, CacheDir: rt.Dirs.Cache})
	if err != nil {
		return append(out, Check{ID: "state.index", Status: Fail, Message: err.Error(), Fix: "Check that the state directory is writable."})
	}
	defer func() {
		if err := s.Close(); err != nil {
			tui.Warning("close the scan index: %v", err)
		}
	}()
	out = append(out, Check{ID: "state.index", Status: Pass, Message: "the scan index opens"})

	mode := Check{ID: "state.mode", Status: Pass, Message: dir + " has mode 0700"}
	if info, err := os.Stat(dir); err == nil && info.Mode().Perm()&0o077 != 0 && !windows() {
		if fix {
			if err := os.Chmod(dir, 0o700); err != nil {
				mode = Check{ID: "state.mode", Status: Fail, Message: err.Error()}
			}
		} else {
			mode = Check{ID: "state.mode", Status: Warn, Message: fmt.Sprintf("%s has mode %#o", dir, info.Mode().Perm()), Fix: "vet doctor --fix"}
		}
	}
	out = append(out, mode)

	issues, err := s.Inspect(ctx)
	if err != nil {
		return append(out, Check{ID: "state.scans", Status: Fail, Message: err.Error()})
	}
	if fix && !issues.Empty() {
		if err := s.Repair(ctx, issues); err != nil {
			return append(out, Check{ID: "state.scans", Status: Fail, Message: err.Error()})
		}
		tui.Success("Repaired the state.")
		issues = &state.Issues{}
	}
	scans := Check{ID: "state.scans", Status: Pass, Message: "every scan has its file and its index entry"}
	var problems []string
	for _, e := range issues.StaleRunning {
		problems = append(problems, fmt.Sprintf("scan %s is marked running, but its process stopped", e.ID))
	}
	for _, e := range issues.MissingFiles {
		problems = append(problems, fmt.Sprintf("scan %s has no scan file", e.ID))
	}
	if n := len(issues.Orphans); n > 0 {
		problems = append(problems, fmt.Sprintf("%d scan files have no index entry", n))
	}
	if len(problems) > 0 {
		scans = Check{ID: "state.scans", Status: Warn, Message: strings.Join(problems, "; "), Fix: "vet doctor --fix"}
	}
	out = append(out, scans)
	return append(out, sizeCheck(ctx, rt.Config, s, fix))
}

func sizeCheck(ctx context.Context, cfg *config.Config, s *state.Store, fix bool) Check {
	r, err := runner.RetentionOf(cfg)
	if err != nil {
		return Check{ID: "state.size", Status: Fail, Message: err.Error(), Fix: "vet config validate"}
	}
	u, err := s.Usage(ctx)
	if err != nil {
		return Check{ID: "state.size", Status: Fail, Message: err.Error()}
	}
	limit := ""
	if r.MaxSize > 0 {
		limit = string(cfg.State.Retention.MaxSize)
	}
	if r.MaxSize > 0 && u.Bytes > r.MaxSize {
		if !fix {
			return Check{ID: "state.size", Status: Warn, Message: fmt.Sprintf("the scans use %s, over the limit of %s", humanize.Bytes(u.Bytes), limit), Fix: "vet doctor --fix"}
		}
		if _, err := s.ApplyRetention(ctx, r, time.Now()); err != nil {
			return Check{ID: "state.size", Status: Fail, Message: err.Error()}
		}
	}
	return Check{ID: "state.size", Status: Pass, Message: sizeMessage(u.Scans, u.Bytes, limit)}
}

// sizeMessage names the limit as the config sets it, as vet state show
// does.
func sizeMessage(scans int, used int64, limit string) string {
	msg := fmt.Sprintf("%d scans use %s", scans, humanize.Bytes(used))
	if limit != "" {
		msg += " of the limit of " + limit
	}
	return msg
}

// githubTokenCheck reports the GitHub token and its source. The actionrefs
// enricher and vet fix call the GitHub API with it.
func githubTokenCheck(ctx context.Context, tp github.TokenProvider) Check {
	source, err := github.Source(ctx, tp)
	switch {
	case err == nil:
		return Check{ID: "github.token", Status: Pass, Message: "GitHub token from " + source}
	case errors.Is(err, github.ErrNoToken):
		return Check{
			ID: "github.token", Status: Warn,
			Message: "no GitHub token. vet calls the GitHub API anonymously, with 60 calls an hour",
			Fix:     "Set GITHUB_TOKEN or run gh auth login to raise the limit.",
		}
	}
	return Check{ID: "github.token", Status: Warn, Message: "vet could not read the GitHub token: " + err.Error()}
}

func credentialCheck(cfg *config.Config, link credentials.Link) (*runner.Cloud, Check) {
	cl, err := runner.OpenCloud(cfg, link)
	if err != nil {
		c := Check{ID: "credentials", Status: Fail, Message: err.Error(), Fix: credentials.HelpIncomplete}
		if ue, ok := usefulerror.AsUsefulError(err); ok {
			c.Message, c.Fix = ue.HumanError(), ue.Help()
		}
		return nil, c
	}
	res := cl.Creds
	c := Check{ID: "credentials", Status: Pass}
	switch {
	case res.Anonymous():
		c.Message = "no credentials: vet uses the community endpoints"
	case res.Credentials.Source() == cloud.CredentialSourceWorkloadIdentity:
		c.Message = fmt.Sprintf("tenant %s from the %s of the job", res.TenantDomain(), res.Source())
	default:
		c.Message = fmt.Sprintf("tenant %s from the %s, profile %s", res.TenantDomain(), res.Source(), res.Profile)
	}
	if res.Warning != "" {
		c.Status, c.Message = Warn, res.Warning
	}
	return cl, c
}

// exchangeCheck runs the workload identity exchange of a run that has a
// workload credential. ok is false for other credentials.
func exchangeCheck(ctx context.Context, creds *credentials.Result) (Check, bool) {
	if _, ok := creds.Workload(); !ok {
		return Check{}, false
	}
	// dry bounds the exchange, so the check sets no timeout of its own.
	if err := creds.Exchange(ctx); err != nil {
		return Check{
			ID: "credentials.exchange", Status: Fail,
			Message: fmt.Sprintf("vet did not get a SafeDep Cloud credential of tenant %s for the workload identity of the job. The error is: %v", creds.TenantDomain(), err),
			Fix:     "Ask a tenant admin for a workload trust rule that covers the repository, or set SAFEDEP_API_KEY.",
		}, true
	}
	return Check{ID: "credentials.exchange", Status: Pass, Message: "SafeDep Cloud gave a workload credential of tenant " + creds.TenantDomain()}, true
}

func endpointChecks(ctx context.Context, cfg *config.Config, cl *runner.Cloud) []Check {
	var off []Check
	for _, name := range []string{insights.Name, malysis.Name} {
		if !builtin.Enabled(cfg, name) {
			off = append(off, Check{ID: "endpoint." + name, Status: Pass, Message: fmt.Sprintf("%s is off: plugins.%s.enabled is false, so vet does not call it", name, name)})
		}
	}
	o := cl.Enrichers(cfg)
	o.Workers = 1
	set, err := enrichers.Build(o)
	if err != nil {
		return []Check{{ID: "endpoint", Status: Fail, Message: err.Error()}}
	}
	defer func() {
		if err := set.Close(); err != nil {
			tui.Warning("close the endpoint connections: %v", err)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	results := set.Probe(ctx)
	out := off
	for _, sp := range set.Specs {
		c := Check{ID: "endpoint." + sp.Name, Status: Pass, Message: sp.Name + " answers"}
		if err := results[sp.Name]; err != nil {
			c = Check{ID: "endpoint." + sp.Name, Status: Fail, Message: sp.Name + " did not answer: " + err.Error(), Fix: "Check the network and HTTPS_PROXY."}
			if errors.Is(err, context.DeadlineExceeded) {
				c.Message = fmt.Sprintf("%s did not answer in %s", sp.Name, probeTimeout)
			}
		}
		out = append(out, c)
	}
	return out
}

func windows() bool { return os.PathSeparator == '\\' }
