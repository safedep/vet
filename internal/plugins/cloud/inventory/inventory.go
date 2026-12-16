// Package inventory sends the inventory of an endpoint audit to SafeDep
// Cloud. The dry/cloud/endpointsync client keeps the events in a log in the
// state directory (decisions P11) until SafeDep Cloud confirms them, so an
// audit that cannot reach SafeDep Cloud sends its events on a later run.
package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	controltowerv1pb "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	servicev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/controltower/v1"
	"buf.build/go/protovalidate"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
	"github.com/safedep/dry/log"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/safedep/vet/v2/internal/credentials"
	"github.com/safedep/vet/v2/internal/plugins/internal/grpcdial"
	"github.com/safedep/vet/v2/internal/plugins/internal/optschema"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// Name is the plugin name, plugins.cloud-inventory.
const Name = "cloud-inventory"

// LogFile returns the name of the event log in the state directory for
// one SafeDep Cloud API and tenant. A switch of the tenant, as with
// --profile, must not send the waiting events of one tenant to another.
//
// endpointMachineID is the endpoint machine id when the endpoint id can
// change between two runs on one state directory: under a workload
// credential, where the endpoint follows the repository, and for an id
// from SAFEDEP_ENDPOINT_ID, cloud.endpoint_id of the user cloud file, a CI
// runner or a Kubernetes workload. An id moves between the variable and the
// file with no change of the log, because the log name comes from the id. The
// client sends the waiting events with the endpoint of the run, so each
// such endpoint needs its own log. It is empty for the plugin option and
// the machine id. These keep the name without the machine id, so that a
// later run still sends the events that an older vet left in the log.
func LogFile(apiURL, tenant, endpointMachineID string) string {
	return "inventory-sync-" + syncKey(apiURL, tenant, endpointMachineID) + ".db"
}

// SentFile returns the name of the sent set beside the log of LogFile.
func SentFile(apiURL, tenant, endpointMachineID string) string {
	return "inventory-sent-" + syncKey(apiURL, tenant, endpointMachineID) + ".db"
}

func syncKey(apiURL, tenant, endpointMachineID string) string {
	key := apiURL + "\n" + tenant
	if endpointMachineID != "" {
		key += "\n" + endpointMachineID
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:6])
}

// oldLogFile is the log of the stub that came before the sync. Its batches
// lack the data that SafeDep Cloud needs, so the syncer deletes it.
const oldLogFile = "inventory-sync.wal"

// toolName names vet in the events and in the endpointsync client.
const toolName = "vet"

// drainTimeout bounds the wait for SafeDep Cloud at the end of an audit.
// The next audit sends the events that wait in the log.
const drainTimeout = 30 * time.Second

// ephemeralDrainTimeout bounds the wait of a run with a temporary state
// directory. vet removes the log at the end of the run, so no later run
// sends what waits.
const ephemeralDrainTimeout = 5 * time.Minute

// markEvery is the number of sightings that vet writes to the log before
// it marks them in the sent set. A stop of the audit then sends at most
// this many sightings again.
const markEvery = 500

// Options are the options of the syncer, plugins.cloud-inventory.options.
type Options struct {
	// EndpointID names the endpoint in SafeDep Cloud. Set it on a machine
	// that changes on each run, such as a CI runner. Empty uses
	// SAFEDEP_ENDPOINT_ID, then the id of a hosted CI runner or a Kubernetes
	// workload, then the host name and the machine id. pmg and the SafeDep
	// CLI resolve the id in the same order, so the tools of one machine
	// show as one endpoint.
	EndpointID string `json:"endpoint_id"`
}

// Decode decodes the options.
func Decode(cfg plugin.Config) (Options, error) {
	var o Options
	err := cfg.Decode(&o)
	return o, err
}

// OptionsSchema returns the JSON Schema of the options.
func (Options) OptionsSchema() []byte { return optschema.Of(&Options{}) }

var _ plugin.Schemer = Options{}

// Client is the part of the endpointsync client that the syncer uses.
type Client interface {
	NewEvent() (*servicev1.ToolEvent, error)
	Emit(ctx context.Context, ev *servicev1.ToolEvent) error
	Sync(ctx context.Context) (int, error)
	Close() error
}

// Syncer sends the inventory of an audit.
type Syncer struct {
	client Client
	close  func() error
	// sent is the sent set, or nil when vet could not open it. With no
	// sent set vet sends each package version as new.
	sent *state.SentSet
	// endpoint is the machine id of the endpoint, and scope the audit
	// scope user. They key the sent set.
	endpoint, scope string
	drain           time.Duration
	ephemeral       bool
	now             func() time.Time
	waiting         int
}

// Option changes a syncer.
type Option func(*Syncer)

// WithSentSet keeps the sent set of one endpoint and audit scope in set.
func WithSentSet(set *state.SentSet, endpoint, scope string) Option {
	return func(s *Syncer) { s.sent, s.endpoint, s.scope = set, endpoint, scope }
}

// WithClock sets the clock of the baseline.
func WithClock(now func() time.Time) Option { return func(s *Syncer) { s.now = now } }

// WithEphemeral marks a run whose state directory vet removes at its end.
// The syncer then waits longer for SafeDep Cloud, and reports the events
// that it could not send.
func WithEphemeral(ephemeral bool) Option {
	return func(s *Syncer) {
		s.ephemeral = ephemeral
		if ephemeral {
			s.drain = ephemeralDrainTimeout
		}
	}
}

// WithDrain sets the time that the syncer waits for SafeDep Cloud.
func WithDrain(d time.Duration) Option { return func(s *Syncer) { s.drain = d } }

// New returns a syncer that sends its events with client.
func New(client Client, opts ...Option) *Syncer {
	s := &Syncer{client: client, close: client.Close, scope: auditScope(), drain: drainTimeout, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Waiting returns the number of events of the last audit that wait in the
// log for the next audit.
func (s *Syncer) Waiting() int { return s.waiting }

// Open connects to the SafeDep Cloud API at apiURL with the credentials of
// the run and opens the event log in stateDir. env is the environment that
// the run detected once. It gives the endpoint id of a CI job or a
// Kubernetes workload.
func Open(o Options, apiURL string, creds *credentials.Result, env *environment.Environment, stateDir, version string, ephemeral bool) (*Syncer, error) {
	ep, err := grpcdial.Cloud(apiURL, creds)
	if err != nil {
		return nil, err
	}
	endpointID, ownLog, err := endpointIDOf(o, creds, env)
	if err != nil {
		return nil, err
	}
	id, err := endpointsync.NewEndpointIdentityResolver(endpointsync.WithEndpointID(endpointID)).Resolve()
	if err != nil {
		// A container or a CI runner can have no machine id. The events of
		// the audit then never reach the log, so a retry cannot help.
		return nil, fmt.Errorf("vet could not name the endpoint (%v). Set SAFEDEP_ENDPOINT_ID or plugins.cloud-inventory.options.endpoint_id to send the inventory", err)
	}
	if err := os.Remove(filepath.Join(stateDir, oldLogFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Warnf("inventory sync: remove %s: %v", oldLogFile, err)
	}
	conn, err := grpcdial.Dial("vet-endpointsync", ep)
	if err != nil {
		return nil, err
	}
	endpointMachineID := ""
	if ownLog {
		endpointMachineID = id.GetMachineId()
	}
	logPath := filepath.Join(stateDir, LogFile(apiURL, creds.TenantDomain(), endpointMachineID))
	if err := privateFile(logPath); err != nil {
		return nil, errors.Join(fmt.Errorf("vet could not open the inventory sync log: %w", err), conn.Close())
	}
	client, err := endpointsync.NewSyncClient(toolName, version, endpointsync.NewGrpcTransport(conn), resolved{id},
		endpointsync.WithWALPath(logPath))
	if err != nil {
		return nil, errors.Join(fmt.Errorf("vet could not open the inventory sync log: %w", err), conn.Close())
	}
	s := New(client, WithEphemeral(ephemeral))
	s.endpoint = id.GetMachineId()
	s.sent = openSentSet(stateDir, SentFile(apiURL, creds.TenantDomain(), endpointMachineID))
	s.close = func() error {
		err := errors.Join(client.Close(), conn.Close())
		if s.sent != nil {
			err = errors.Join(err, s.sent.Close())
		}
		return err
	}
	return s, nil
}

// openSentSet opens the sent set, or returns nil with a warning. The audit
// then sends each package version as new, and the inventory still goes.
func openSentSet(dir, name string) *state.SentSet {
	set, err := state.OpenSentSet(context.Background(), dir, name)
	if err != nil {
		log.Warnf("inventory sync: vet sends each package version as new, because it could not open the sent set %s: %v", filepath.Join(dir, name), err)
		return nil
	}
	return set
}

// endpointIDOf returns the endpoint id of the sync, and whether the id
// needs its own log (see LogFile). dry resolves it in the order that every
// SafeDep tool uses, so that the tools of one endpoint check in as one
// endpoint. Under a workload credential, SafeDep Cloud accepts only the
// machine id of the endpoint id that it derives from the job, and
// endpointsync derives the machine id from the endpoint id.
func endpointIDOf(o Options, creds *credentials.Result, env *environment.Environment) (string, bool, error) {
	if _, ok := creds.Workload(); !ok {
		resolved, err := endpointsync.ResolveEndpointID(o.EndpointID, env)
		if err != nil {
			return "", false, fmt.Errorf("vet could not name the endpoint: %w", err)
		}
		log.Debugf("inventory sync: the endpoint id comes from the source %s", resolved.Source)
		ownLog := resolved.Source != endpointsync.EndpointIDSourceTool && resolved.Source != endpointsync.EndpointIDSourceMachine
		return resolved.ID, ownLog, nil
	}
	id, err := credentials.WorkloadEndpointID(os.Getenv)
	if err != nil {
		return "", false, err
	}
	variable := os.Getenv(endpointsync.EndpointIDEnvVar)
	if o.EndpointID != "" && o.EndpointID != id || variable != "" && variable != id {
		log.Warnf("inventory sync: the workload credential names the endpoint %s, so vet does not use "+
			"plugins.cloud-inventory.options.endpoint_id or SAFEDEP_ENDPOINT_ID", id)
	}
	return id, true, nil
}

// resolved gives the identity that Open resolved, so the client does not
// resolve it again and lose the hint on endpoint_id.
type resolved struct {
	id *controltowerv1pb.EndpointIdentity
}

func (r resolved) Resolve() (*controltowerv1pb.EndpointIdentity, error) { return r.id, nil }

// privateFile makes the log with mode 0600 before SQLite opens it, because
// the log holds the inventory of each user of the machine. SQLite gives
// its journal files the mode of the log. An older log gets the mode too.
func privateFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// Close closes the event log and the connection.
func (s *Syncer) Close() error { return s.close() }

// Audit is what the syncer sends of one audit.
type Audit struct {
	// ScanID ties the events of one audit together.
	ScanID string
	Items  []report.InventoryItem
	// Manifests and Packages are the manifests and the packages of the
	// audit. Each package names its manifests.
	Manifests []*model.Manifest
	Packages  []Package
	// Root is the volume root of the audit, which a relative manifest path
	// starts from. Homes are the home directories that it read.
	Root  string
	Homes []plugin.Home
}

// Package is what the syncer keeps of a package record: its identity and
// how each manifest holds it, with no enrichment.
type Package struct {
	ID   model.PackageVersion
	Uses []PackageUse
}

// PackageUse is how one manifest holds a package. Local marks a manifest
// that builds the package from its own tree.
type PackageUse struct {
	ManifestID         string
	Direct, Dev, Local bool
}

// PackageOf returns what the syncer keeps of a package record. The record
// keeps the local flag of its first manifest only, so local gives the
// flag of each manifest.
func PackageOf(e *report.PackageEntry, local map[state.ManifestPackage]bool) Package {
	p := Package{ID: e.ID, Uses: make([]PackageUse, 0, len(e.ManifestIDs))}
	for _, id := range e.ManifestIDs {
		in := e.In(id)
		p.Uses = append(p.Uses, PackageUse{
			ManifestID: id, Direct: in.Direct, Dev: in.Dev,
			Local: local[state.ManifestPackage{ManifestID: id, Key: e.ID.Key()}],
		})
	}
	return p
}

// ReadAudit reads the audit of the scan s from the scan state.
func ReadAudit(ctx context.Context, s *state.Scan, scanID string) (Audit, error) {
	homes, err := s.EndpointHomes(ctx)
	if err != nil {
		return Audit{}, err
	}
	local, err := s.LocalPackages(ctx)
	if err != nil {
		return Audit{}, err
	}
	a := Audit{ScanID: scanID, Root: homes.Root, Homes: homes.Homes}
	for rec, err := range s.Records(ctx) {
		if err != nil {
			return Audit{}, err
		}
		switch {
		case rec.Inventory != nil:
			a.Items = append(a.Items, *rec.Inventory)
		case rec.Manifest != nil:
			a.Manifests = append(a.Manifests, rec.Manifest)
		case rec.Package != nil:
			a.Packages = append(a.Packages, PackageOf(rec.Package, local))
		}
	}
	return a, nil
}

// Sync writes the events of an audit to the log, then sends the log. The
// log gets the item events, the summary and then the package sightings.
// After an error of the send, the events wait in the log for the next run.
func (s *Syncer) Sync(ctx context.Context, a Audit) error {
	found, refused := versions(a)
	w := &writer{s: s, scanID: a.ScanID, invalid: refused}
	items := events(a, len(found))
	for i, ev := range items {
		if _, err := w.write(ctx, ev, nil); err != nil {
			w.failed += len(items) - i - 1
			break
		}
	}
	w.sightings(ctx, plan(found, s.loadSent(ctx), s.endpoint, s.now()))
	if w.invalid > 0 {
		log.Warnf("inventory sync: vet did not send %d events that break the rules of the API contract", w.invalid)
	}
	// vet sends the log also after a failed write. A full log refuses new
	// events, and only a send empties it.
	drain, cancel := context.WithTimeout(ctx, s.drain)
	defer cancel()
	sent, err := s.client.Sync(drain)
	s.waiting = 0
	var errs []error
	if w.failed > 0 {
		errs = append(errs, fmt.Errorf("vet could not write %d of the %d events of the audit to the sync log (%w)", w.failed, w.written+w.failed, w.firstErr))
	}
	switch {
	case errors.Is(err, endpointsync.ErrNotEntitled):
		s.forget(context.WithoutCancel(ctx))
		errs = append(errs, errNotEntitled)
	case err != nil && s.ephemeral && ctx.Err() == nil:
		cause := unavailable(err)
		if errors.Is(drain.Err(), context.DeadlineExceeded) {
			cause = "vet waited " + s.drain.String() + " for SafeDep Cloud"
		}
		errs = append(errs, fmt.Errorf("vet did not send %d of the %d events of the audit to SafeDep Cloud. %s. The state directory of this run is temporary, so vet does not send them later",
			max(w.written-sent, 0), w.written, cause))
	case err != nil && sent > 0 && errors.Is(drain.Err(), context.DeadlineExceeded) && ctx.Err() == nil:
		s.waiting = max(w.written-sent, 0)
	case err != nil:
		errs = append(errs, errors.New(unavailable(err)+". vet sends the inventory on the next audit"))
	case sent < w.written:
		// The client drops an event that SafeDep Cloud refuses, and keeps an
		// event over the quota for the next send. sent also counts the
		// events of earlier audits, so a shortfall can hide behind them.
		errs = append(errs, fmt.Errorf("SafeDep Cloud did not confirm %d of the %d events of the audit. vet sends the events that wait on the next audit. Run with --debug to see the reasons",
			w.written-sent, w.written))
	}
	return errors.Join(errs...)
}

// forget clears the sent set of the endpoint after the client dropped the
// waiting events, so the next audit that SafeDep Cloud takes sends each
// version again. The log holds the events of each audit scope, so vet
// clears each scope.
func (s *Syncer) forget(ctx context.Context) {
	if s.sent == nil {
		return
	}
	if err := s.sent.Forget(ctx, s.endpoint); err != nil {
		log.Warnf("inventory sync: %v. vet sends some package versions again only on their baseline day", err)
	}
}

// loadSent returns the sent set of the endpoint and the audit scope. A
// sent set that vet cannot read is empty, so the audit sends each version
// as new.
func (s *Syncer) loadSent(ctx context.Context) map[state.SentVersion]state.Sent {
	if s.sent == nil {
		return nil
	}
	if _, err := s.sent.Prune(ctx, s.now().Add(-sentKeep)); err != nil {
		log.Warnf("inventory sync: %v", err)
	}
	sent, err := s.sent.Load(ctx, s.endpoint, s.scope)
	if err != nil {
		log.Warnf("inventory sync: vet sends each package version as new: %v", err)
		return nil
	}
	return sent
}

// writer writes the events of one audit to the log and counts them.
type writer struct {
	s       *Syncer
	scanID  string
	written int
	invalid int
	// failed counts the events that vet did not write after an error of
	// the log, and firstErr is the first such error.
	failed   int
	firstErr error
}

// write writes one event. It reports whether the log took the event, and
// the error of the log.
func (w *writer) write(ctx context.Context, ev event, sg *sighting) (bool, error) {
	te, err := w.s.client.NewEvent()
	if err != nil {
		w.fail(err)
		return false, err
	}
	te.SetVetEvent(ev.vet)
	te.SetInvocationId(w.scanID)
	if ev.user != nil {
		te.SetInvocationContext(invocationContext(ev.user))
	}
	// SafeDep Cloud refuses a whole batch for one event that breaks the
	// contract, and the batch then stays at the head of the log.
	if err := validate(te); err != nil {
		w.invalid++
		if sg != nil {
			log.Debugf("inventory sync: %s %s@%s: %v", sg.id.Ecosystem, sg.id.Name, sg.id.Version, err)
		}
		return false, nil
	}
	if err := w.s.client.Emit(ctx, te); err != nil {
		w.fail(err)
		return false, err
	}
	w.written++
	return true, nil
}

func (w *writer) fail(err error) {
	w.failed++
	if w.firstErr == nil {
		w.firstErr = err
	}
}

// sightings writes the sightings and marks each one that the log took in
// the sent set. vet marks them in parts, and once more after a stop of the
// audit, so a stop sends at most markEvery sightings again. An error of
// the log, such as a full log or a full disk, stops the writes: the next
// sightings would fail the same way.
func (w *writer) sightings(ctx context.Context, sgs []sighting) {
	var rows []state.SentRow
	now := w.s.now()
	for i := range sgs {
		if ctx.Err() != nil {
			break
		}
		sg := &sgs[i]
		ok, err := w.write(ctx, event{vet: sightingEvent(*sg, w.s.scope)}, sg)
		if err != nil {
			w.failed += len(sgs) - i - 1
			break
		}
		if !ok {
			continue
		}
		rows = append(rows, state.SentRow{SentVersion: sg.id, Sent: state.Sent{Digest: sg.digest, SentAt: now}})
		if len(rows) == markEvery {
			w.s.mark(ctx, rows)
			rows = nil
		}
	}
	w.s.mark(context.WithoutCancel(ctx), rows)
}

// mark writes rows to the sent set. A failed write only costs a resend of
// the versions on the next audit.
func (s *Syncer) mark(ctx context.Context, rows []state.SentRow) {
	if s.sent == nil || len(rows) == 0 {
		return
	}
	if err := s.sent.Mark(ctx, s.endpoint, s.scope, rows); err != nil {
		log.Warnf("inventory sync: the next audit sends %d package versions again: %v", len(rows), err)
	}
}

var validator = sync.OnceValue(func() protovalidate.Validator {
	v, err := protovalidate.New()
	if err != nil {
		log.Warnf("inventory sync: vet sends the events with no check of the API contract: %v", err)
		return nil
	}
	return v
})

// validate checks an event against the rules of the API contract.
func validate(ev *servicev1.ToolEvent) error {
	v := validator()
	if v == nil {
		return nil
	}
	return v.Validate(ev)
}

// errNotEntitled explains an entitlement denial. The endpointsync client
// dropped the waiting events. vet clears the sent set, so the next audit
// that SafeDep Cloud takes sends each package version again.
var errNotEntitled = errors.New("the SafeDep plan of the tenant does not include the endpoint inventory, so SafeDep Cloud did not take the inventory. " +
	"vet dropped the events that waited in the sync log. Ask the owner of the tenant to add the endpoint inventory to the plan")

// unavailable explains a failed send. The API gateway answers a key that
// it refuses with a plain HTTP 401 or 403, which grpc-go reports as
// Unauthenticated, PermissionDenied, or Internal with no trailers behind
// some proxies. Without the hint the user sees a transport error and does
// not know to check the key.
func unavailable(err error) string {
	const base = "vet could not send the inventory to SafeDep Cloud"
	st, ok := status.FromError(err)
	if ok && (st.Code() == codes.Unauthenticated || st.Code() == codes.PermissionDenied ||
		st.Code() == codes.Internal && strings.Contains(st.Message(), "without sending trailers")) {
		return base + ". SafeDep Cloud refused the credential. Make sure that it can sync endpoints and that it belongs to the tenant"
	}
	return fmt.Sprintf("%s (%v)", base, err)
}
