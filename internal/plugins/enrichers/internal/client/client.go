// Package client holds what the SafeDep enrichers share: the ecosystem
// mapping, the errors and the worker pool. grpcdial makes the connection.
package client

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/safedep/vet/v2/internal/plugins/internal/egress"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// ErrNoEcosystem means that the SafeDep services do not take the ecosystem.
var ErrNoEcosystem = errors.New("the SafeDep API has no ecosystem for the package")

// ErrNotSent means that vet keeps the package names of the ecosystem on the
// machine. egress holds the ecosystems that vet sends.
var ErrNotSent = errors.New("vet does not send the package names of the ecosystem to SafeDep")

// CodeNotSent is the diagnostic of an enricher that kept the packages of an
// ecosystem on the machine. The enricher did not check them.
const CodeNotSent = "enrich_not_sent"

// NotSent records the ecosystems whose packages an enricher kept on the
// machine, so the report says that the enricher did not check them. A scan
// with no diagnostic would look clean.
type NotSent struct {
	mu         sync.Mutex
	ecosystems map[model.Ecosystem]bool
}

func (n *NotSent) add(e model.Ecosystem) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ecosystems == nil {
		n.ecosystems = map[model.Ecosystem]bool{}
	}
	n.ecosystems[e] = true
}

// Diagnostics returns one warning for each ecosystem that the enricher kept.
// service is the name of the data source for a person.
func (n *NotSent) Diagnostics(service string) []report.Diagnostic {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []report.Diagnostic
	for _, e := range slices.Sorted(maps.Keys(n.ecosystems)) {
		out = append(out, report.Diagnostic{
			Level: report.DiagnosticWarning, Code: CodeNotSent,
			Message: fmt.Sprintf("vet does not send the names of %s packages to SafeDep, so %s did not check them.", e, service),
		})
	}
	return out
}

// gap G2: the SafeDep API has ECOSYSTEM_PUB, but the services validate the
// ecosystem against an older SDK and reject it. Pub packages get no
// enrichment until the services run on the new SDK.
var notServed = map[model.Ecosystem]bool{model.EcosystemPub: true}

// PackageVersion returns the wire form of a package: the raw name and
// version, as the manifest writes them. The service folds them under its own
// rule.
func PackageVersion(id model.PackageVersion) (*packagev1.PackageVersion, error) {
	if !egress.Sends(id.Ecosystem()) {
		return nil, fmt.Errorf("%w: %s", ErrNotSent, id.Ecosystem())
	}
	if notServed[id.Ecosystem()] {
		return nil, fmt.Errorf("%w: %s", ErrNoEcosystem, id.Ecosystem())
	}
	return id.RawProto(), nil
}

// Unavailable reports a gRPC error of a backend that does not answer.
func Unavailable(err error) bool {
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded, codes.ResourceExhausted, codes.Aborted:
		return true
	}
	return errors.Is(err, context.DeadlineExceeded)
}

// packageError is the error of a backend call for one package. A person
// reads it as a diagnostic, so a gRPC error gets a short text in place of
// the status dump.
type packageError struct {
	ID  model.PackageVersion
	Err error
}

func (e *packageError) Error() string {
	s, ok := status.FromError(e.Err)
	if !ok {
		return fmt.Sprintf("%s: %v", e.ID, e.Err)
	}
	return fmt.Sprintf("The backend did not answer for %s (%s).", e.ID, codeText(s.Code()))
}

func (e *packageError) Unwrap() error { return e.Err }

var codeTexts = map[codes.Code]string{
	codes.Canceled:           "cancelled",
	codes.Unknown:            "unknown error",
	codes.InvalidArgument:    "invalid request",
	codes.AlreadyExists:      "conflict",
	codes.PermissionDenied:   "permission denied",
	codes.FailedPrecondition: "invalid request",
	codes.OutOfRange:         "invalid request",
	codes.Unimplemented:      "not supported",
	codes.Internal:           "internal error",
	codes.DataLoss:           "internal error",
	codes.Unauthenticated:    "credential not accepted",
}

func codeText(c codes.Code) string {
	if t, ok := codeTexts[c]; ok {
		return t
	}
	return strings.ToLower(c.String())
}

// Each calls fn for each package with at most workers calls at once. A
// NotFound answer, a package with no API ecosystem and a package that vet
// does not send are no data. notSent records the ecosystems of the packages
// that vet does not send. When the
// backend does not answer, Each returns an error that wraps
// plugin.ErrUnavailable. It returns the first other error.
func Each(ctx context.Context, workers int, pkgs []*model.Package, notSent *NotSent, fn func(context.Context, *model.Package) error) error {
	if workers <= 0 {
		workers = 8
	}
	var (
		mu          sync.Mutex
		firstErr    error
		unavailable bool
		wg          sync.WaitGroup
	)
	sem := make(chan struct{}, workers)
	for _, p := range pkgs {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			err := fn(ctx, p)
			if errors.Is(err, ErrNotSent) {
				notSent.add(p.ID.Ecosystem())
				return
			}
			if err == nil || status.Code(err) == codes.NotFound || errors.Is(err, ErrNoEcosystem) {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if Unavailable(err) {
				unavailable = true
				return
			}
			if firstErr == nil {
				firstErr = &packageError{ID: p.ID, Err: err}
			}
		}()
	}
	wg.Wait()
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case firstErr != nil:
		return firstErr
	case unavailable:
		return plugin.ErrUnavailable
	}
	return nil
}
