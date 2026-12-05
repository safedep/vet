package engine

import (
	"context"
	"errors"

	"github.com/safedep/dry/log"

	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// enrich runs each enricher on the packages that lack its result, one
// batch at a time. The cache answers first. A batch that fails is recorded
// as failed, so a continued scan tries it again, and the scan goes on.
func (r *run) enrich(ctx context.Context) error {
	p, err := r.enrichProgress(ctx)
	if err != nil {
		return err
	}
	for _, e := range r.o.Enrichers {
		if err := r.enrichWith(ctx, e, p); err != nil {
			return err
		}
	}
	// An enricher that had no package to enrich can still be preparing,
	// and its diagnostics must wait for its work.
	r.prepared.Wait()
	r.reachReport()
	if r.reachChanged {
		if err := r.writeReach(ctx); err != nil {
			return err
		}
	}
	if err := r.findCapabilities(ctx); err != nil {
		return err
	}
	r.enrichDiagnostics()
	return nil
}

// prepare starts the Prepare of each enricher. stop cancels the work that
// is still running and waits for it, so no goroutine outlives the stages.
func (r *run) prepare(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	for _, e := range r.o.Enrichers {
		if w, ok := e.Plugin.(plugin.WorkReporter); ok {
			w.ReportWork(r.o.Observer.Work)
		}
		p, ok := e.Plugin.(plugin.Preparer)
		if !ok {
			continue
		}
		r.prepared.Go(func() {
			if err := p.Prepare(ctx); err != nil {
				log.Debugf("prepare %s: %v", e.Name, err)
			}
		})
	}
	return func() {
		cancel()
		r.prepared.Wait()
	}
}

// enrichDiagnostics adds the diagnostics that each enricher reports about
// its own work.
func (r *run) enrichDiagnostics() {
	for _, e := range r.o.Enrichers {
		r.pluginDiagnostics("", e.Name, e.Plugin)
	}
}

// pluginDiagnostics adds the diagnostics of a plugin that reports them, for
// the stage that writes them again. A diagnostic with no component gets the
// name of the plugin.
func (r *run) pluginDiagnostics(stage, name string, p any) {
	d, ok := p.(plugin.Diagnoser)
	if !ok {
		return
	}
	for _, diag := range d.Diagnostics() {
		if diag.Component == "" {
			diag.Component = name
		}
		r.diags.putIn(stage, &diag)
	}
}

// enrichProgress reports the enrich stage in packages. Each enricher
// checks each package, so the packages done are the share of the checks
// done. A continued scan starts with the checks that an earlier run saved.
type enrichProgress struct {
	obs      Observer
	packages int
	checks   int
	done     int
}

func (r *run) enrichProgress(ctx context.Context) (*enrichProgress, error) {
	p := &enrichProgress{obs: r.o.Observer}
	for _, e := range r.o.Enrichers {
		all, todo, err := r.res.Scan.EnrichCounts(ctx, state.EnrichQuery{Enricher: e.Name, Introduced: r.o.BaseRef != ""})
		if err != nil {
			return nil, err
		}
		p.packages = all
		p.checks += all
		p.done += all - todo
	}
	p.add(0)
	return p, nil
}

func (p *enrichProgress) add(checks int) {
	p.done += checks
	done := p.packages
	if p.checks > 0 {
		done = min(p.done*p.packages/p.checks, p.packages)
	}
	p.obs.Progress(StageEnrich, done, p.packages)
}

// findCapabilities asks each enricher that finds capabilities, and writes
// them in place of those of an earlier run. A finder that fails adds a
// diagnostic, as a failed batch does, and the scan goes on.
func (r *run) findCapabilities(ctx context.Context) error {
	var finders []Enricher
	for _, e := range r.o.Enrichers {
		if _, ok := e.Plugin.(plugin.CapabilityFinder); ok {
			finders = append(finders, e)
		}
	}
	var caps []report.Capability
	if len(finders) > 0 {
		pkgs, err := r.scanPackages(ctx)
		if err != nil {
			return err
		}
		for _, e := range finders {
			cs, err := e.Plugin.(plugin.CapabilityFinder).Capabilities(ctx, pkgs)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ctxErr
				}
				r.enrichError(e.Name, err)
				continue
			}
			caps = append(caps, cs...)
		}
	}
	return r.res.Scan.ReplaceCapabilities(ctx, caps)
}

// scanPackages returns each package of the scan one time.
func (r *run) scanPackages(ctx context.Context) ([]*model.Package, error) {
	out := []*model.Package{}
	seen := map[model.PackageKey]bool{}
	for p, err := range r.res.Scan.Packages(ctx, plugin.PackageQuery{}) {
		if err != nil {
			return nil, err
		}
		if !seen[p.ID.Key()] {
			seen[p.ID.Key()] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func (r *run) enrichWith(ctx context.Context, e Enricher, p *enrichProgress) error {
	scan := r.res.Scan
	after := ""
	limit := r.o.BatchSize
	if e.Whole {
		limit = -1
	}
	for {
		batch, err := scan.PackagesToEnrich(ctx, state.EnrichQuery{
			Enricher: e.Name, After: after, Limit: limit, Introduced: r.o.BaseRef != "" && !e.Whole,
		})
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			if e.Prior && r.o.BaseRef != "" {
				return r.enrichPrior(ctx, e)
			}
			return nil
		}
		after = string(batch[len(batch)-1].ID.Key())

		results, err := r.enrichBatch(ctx, e, batch)
		if err != nil {
			return err
		}
		if err := scan.SaveEnrichments(ctx, results); err != nil {
			return err
		}
		p.add(len(batch))
	}
}

func (r *run) enrichBatch(ctx context.Context, e Enricher, batch []*model.Package) ([]state.EnrichmentResult, error) {
	var todo []*model.Package
	var results []state.EnrichmentResult
	for _, p := range batch {
		// A registry has no data for a package with no version or a local
		// package, and the API rejects an empty version.
		if !p.Checkable() && !e.Local {
			results = append(results, state.EnrichmentResult{Package: p, Enricher: e.Name, Status: state.EnrichmentOK})
			continue
		}
		todo = append(todo, p)
	}
	useCache := r.o.Cache != nil && e.TTL > 0
	if useCache && !r.o.NoCacheRead && len(todo) > 0 {
		hits, misses, err := r.o.Cache.Lookup(ctx, e.Name, e.Version, todo)
		if err != nil {
			return nil, err
		}
		results, todo = append(results, hits...), misses
	}
	if len(todo) == 0 {
		return results, nil
	}

	before := make([]model.Enrichment, len(todo))
	for i, p := range todo {
		before[i] = p.Enrichment
	}
	status := state.EnrichmentOK
	if err := e.Plugin.Enrich(ctx, todo); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// A usage error, as an entry point that names no function, is the
		// fault of the user. The scan stops, so the user fixes it.
		if app.ExitCode(err) == app.ExitUsage {
			return nil, err
		}
		status = state.EnrichmentFailed
		r.enrichError(e.Name, err)
		r.sourceFailed(e, err)
	}
	fresh := make([]state.EnrichmentResult, 0, len(todo))
	for _, p := range todo {
		fresh = append(fresh, state.EnrichmentResult{Package: p, Enricher: e.Name, Status: status})
	}
	if useCache {
		own := make([]state.EnrichmentResult, 0, len(fresh))
		var drop []model.PackageVersion
		for i, res := range fresh {
			// A result must not carry the data of another enricher, or a
			// cache hit puts back an old result of that enricher.
			res.Package = &model.Package{ID: res.Package.ID, Enrichment: res.Package.Since(before[i])}
			if e.Keep != nil && !e.Keep(res.Package.Enrichment) {
				// A refresh (--no-cache) replaced the data of an entry that
				// may exist. A failed call keeps the entry.
				if status == state.EnrichmentOK {
					drop = append(drop, res.Package.ID)
				}
				continue
			}
			own = append(own, res)
		}
		if err := r.o.Cache.Drop(ctx, e.Name, e.Version, drop); err != nil {
			return nil, err
		}
		if err := r.o.Cache.Put(ctx, e.Version, e.TTL, own); err != nil {
			return nil, err
		}
	}
	return append(results, fresh...), nil
}

// enrichError records a failed batch. A backend that does not answer is a
// warning: the controls that need its data fail open.
func (r *run) enrichError(name string, err error) {
	if errors.Is(err, plugin.ErrUnavailable) {
		msg := "The backend did not answer. The controls that need its data did not run on some packages."
		var u plugin.UnavailableError
		if errors.As(err, &u) {
			msg = string(u)
		}
		r.diags.add(report.DiagnosticWarning, report.CodeEnrichUnavailable, name, msg)
		return
	}
	r.diags.add(report.DiagnosticError, report.CodeEnrichFailed, name, err.Error())
}

// enrichPrior enriches the previous versions of the upgraded and the
// downgraded packages. The cache answers first, because the data of a
// version does not depend on the scan.
func (r *run) enrichPrior(ctx context.Context, e Enricher) error {
	todo, err := r.res.Scan.PriorToEnrich(ctx)
	if err != nil {
		return err
	}
	for len(todo) > 0 {
		n := min(len(todo), r.o.BatchSize)
		results, err := r.enrichBatch(ctx, e, todo[:n])
		if err != nil {
			return err
		}
		pkgs := make([]*model.Package, 0, len(results))
		for _, res := range results {
			pkgs = append(pkgs, res.Package)
		}
		if err := r.res.Scan.SavePrior(ctx, pkgs); err != nil {
			return err
		}
		todo = todo[n:]
	}
	return nil
}
