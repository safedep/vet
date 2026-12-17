package inventory_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	controltowerv1pb "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	servicev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/controltower/v1"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/safedep/vet/v2/internal/golden"
	"github.com/safedep/vet/v2/internal/plugins/cloud/inventory"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

var auditRoot = string(filepath.Separator)

// packageAudit gives an audit of alice with one package version in each
// named lockfile. The paths start at the volume root.
func packageAudit(t *testing.T, lockfiles map[string][]string) inventory.Audit {
	t.Helper()
	a := inventory.Audit{
		ScanID: "s-1", Root: auditRoot, Items: audit.Items[:1],
		Homes: []plugin.Home{{Path: filepath.Join(auditRoot, "home", "alice"), User: alice}},
	}
	entries := map[string]*report.PackageEntry{}
	var names []string
	for path, pkgs := range lockfiles {
		m := &model.Manifest{ID: "m-" + path, Path: path, Kind: model.ManifestKindLockfile, Extractor: "javascript/packagelockjson"}
		a.Manifests = append(a.Manifests, m)
		for _, name := range pkgs {
			e, ok := entries[name]
			if !ok {
				id, err := model.NewPackageVersion(model.EcosystemNpm, name, "1.0.0")
				require.NoError(t, err)
				e = &report.PackageEntry{PURL: id.PURL(), Package: model.Package{ID: id, Direct: true}}
				entries[name] = e
				names = append(names, name)
			}
			e.ManifestIDs = append(e.ManifestIDs, m.ID)
		}
	}
	for _, n := range names {
		a.Packages = append(a.Packages, inventory.PackageOf(entries[n], nil))
	}
	return a
}

type sightingRun struct {
	t   *testing.T
	set *state.SentSet
	now time.Time
}

func newSightingRun(t *testing.T) *sightingRun {
	t.Helper()
	set, err := state.OpenSentSet(context.Background(), t.TempDir(), "inventory-sent-test.db")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, set.Close()) })
	return &sightingRun{t: t, set: set, now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
}

func (r *sightingRun) syncer(c *fakeClient, opts ...inventory.Option) *inventory.Syncer {
	return inventory.New(c, append([]inventory.Option{
		inventory.WithSentSet(r.set, "m-1", "alice"), inventory.WithClock(func() time.Time { return r.now }),
	}, opts...)...)
}

// sync runs one audit and returns the reason of each package sighting, by
// package name.
func (r *sightingRun) sync(a inventory.Audit) map[string]string {
	r.t.Helper()
	c := &fakeClient{}
	require.NoError(r.t, r.syncer(c).Sync(context.Background(), a))
	return reasons(c.emitted)
}

func reasons(evs []*servicev1.ToolEvent) map[string]string {
	out := map[string]string{}
	for _, ev := range evs {
		if isPackage(ev) {
			p := ev.GetVetEvent().GetItemObserved()
			out[p.GetName()] = p.GetPackage().GetReason().String()
		}
	}
	return out
}

func TestSightingsAcrossAudits(t *testing.T) {
	r := newSightingRun(t)
	app := filepath.ToSlash(filepath.Join("home", "alice", "app", "package-lock.json"))
	web := filepath.ToSlash(filepath.Join("home", "alice", "web", "package-lock.json"))
	first := packageAudit(t, map[string][]string{app: {"left-pad", "chalk"}})

	assert.Equal(t, map[string]string{"left-pad": "REASON_NEW", "chalk": "REASON_NEW"}, r.sync(first), "the first audit sends each version")
	assert.Empty(t, r.sync(first), "an audit with no change sends no sighting")

	moved := packageAudit(t, map[string][]string{app: {"left-pad", "chalk"}, web: {"chalk"}})
	assert.Equal(t, map[string]string{"chalk": "REASON_CHANGED"}, r.sync(moved), "a version in one more place changed")

	removed := packageAudit(t, map[string][]string{app: {"left-pad"}, web: {}})
	assert.Empty(t, r.sync(removed), "vet sends no sighting for a version that left")

	r.now = r.now.Add(31 * 24 * time.Hour)
	assert.Equal(t, map[string]string{"left-pad": "REASON_BASELINE"}, r.sync(removed), "a version past its baseline day goes again")
	assert.Empty(t, r.sync(removed))
}

// TestSightingEvents pins the events of an audit with packages, and checks
// each one against the rules of the API contract. The summary goes before
// the sightings, so the log does not hold it behind them.
func TestSightingEvents(t *testing.T) {
	r := newSightingRun(t)
	c := &fakeClient{}
	a := packageAudit(t, map[string][]string{
		filepath.ToSlash(filepath.Join("home", "alice", "app", "package-lock.json")): {"left-pad"},
		filepath.ToSlash(filepath.Join("srv", "app", "package-lock.json")):           {"left-pad"},
	})
	require.NoError(t, r.syncer(c).Sync(context.Background(), a))

	require.Len(t, c.emitted, 3)
	assert.Equal(t, controltowerv1pb.VetInventoryEventType_VET_INVENTORY_EVENT_TYPE_SCAN_SUMMARY, c.emitted[1].GetVetEvent().GetEventType())
	assert.Equal(t, map[string]uint32{"INVENTORY_ITEM_KIND_MCP_SERVER": 1, "INVENTORY_ITEM_KIND_PACKAGE": 1},
		c.emitted[1].GetVetEvent().GetScanSummary().GetPerKindCounts())
	var got []any
	for _, ev := range c.emitted[2:] {
		b, err := protojson.Marshal(ev)
		require.NoError(t, err)
		var m any
		require.NoError(t, json.Unmarshal(b, &m))
		got = append(got, m)
	}
	if filepath.Separator == '/' {
		golden.AssertJSON(t, filepath.Join("testdata", "sightings.golden"), got)
	}
}

func TestSightingsWithNoSentSet(t *testing.T) {
	a := packageAudit(t, map[string][]string{"srv/package-lock.json": {"left-pad"}})
	for range 2 {
		c := &fakeClient{}
		require.NoError(t, inventory.New(c).Sync(context.Background(), a))
		assert.Equal(t, map[string]string{"left-pad": "REASON_NEW"}, reasons(c.emitted), "each run with no sent set sends each version")
	}
}

// TestSightingsThatTheLogDoesNotTake checks that vet marks only the
// sightings that the log took, so the next audit sends the others.
func TestSightingsThatTheLogDoesNotTake(t *testing.T) {
	long := "srv/" + strings.Repeat("d", 5000) + "/package-lock.json"
	cases := []struct {
		name    string
		audit   func(t *testing.T) inventory.Audit
		client  *fakeClient
		wantErr string
	}{
		{
			name:   "a sighting that breaks the API contract",
			audit:  func(t *testing.T) inventory.Audit { return packageAudit(t, map[string][]string{long: {"left-pad"}}) },
			client: &fakeClient{},
		},
		{
			name: "a full log",
			audit: func(t *testing.T) inventory.Audit {
				return packageAudit(t, map[string][]string{"srv/package-lock.json": {"left-pad"}})
			},
			client:  &fakeClient{packageErr: endpointsync.ErrWALFull},
			wantErr: "could not write 1 of the 3 events",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newSightingRun(t)
			err := r.syncer(tc.client).Sync(context.Background(), tc.audit(t))
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Empty(t, reasons(tc.client.emitted))
			assert.Equal(t, 2, len(tc.client.emitted), "the item and the summary still go")
			sent, err := r.set.Load(context.Background(), "m-1", "alice")
			require.NoError(t, err)
			assert.Empty(t, sent)
		})
	}
}

// TestSightingsAfterAStop guards a stop of the audit, such as a job
// timeout: vet marks each sighting that the log took, so the next audit
// does not write them again.
func TestSightingsAfterAStop(t *testing.T) {
	r := newSightingRun(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	c := &fakeClient{onPackage: func() {
		n++
		if n == 3 {
			cancel()
		}
	}}
	a := packageAudit(t, map[string][]string{"srv/package-lock.json": {"a", "b", "c", "d"}})
	assert.Error(t, r.syncer(c).Sync(ctx, a))
	sent, err := r.set.Load(context.Background(), "m-1", "alice")
	require.NoError(t, err)
	assert.Len(t, sent, 2, "the two sightings that the log took before the stop")
}

func TestDrain(t *testing.T) {
	a := packageAudit(t, map[string][]string{"srv/package-lock.json": {"left-pad"}})
	cases := []struct {
		name        string
		client      *fakeClient
		ephemeral   bool
		wantErr     string
		wantWaiting int
	}{
		{name: "the time ends after a part went", client: &fakeClient{wait: true, waitSent: 1}, wantWaiting: 2},
		{name: "the time ends and nothing went", client: &fakeClient{wait: true}, wantErr: "next audit"},
		{name: "a temporary state directory", client: &fakeClient{wait: true, waitSent: 1}, ephemeral: true, wantErr: "did not send 2 of the 3 events"},
		{name: "a refused credential after a part went", client: &fakeClient{syncErr: errors.New("refused"), refused: 2}, wantErr: "refused"},
		{
			name: "a temporary state directory and SafeDep Cloud away", client: &fakeClient{syncErr: errors.New("connection refused"), refused: 3}, ephemeral: true,
			wantErr: "did not send 3 of the 3 events of the audit to SafeDep Cloud. vet could not send the inventory to SafeDep Cloud (connection refused). The state directory of this run is temporary",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := inventory.New(tc.client, inventory.WithEphemeral(tc.ephemeral), inventory.WithDrain(10*time.Millisecond))
			err := s.Sync(context.Background(), a)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
			} else {
				assert.NoError(t, err)
			}
			if tc.ephemeral {
				assert.NotContains(t, err.Error(), "next audit", "vet removes the log of a run with a temporary state directory")
			}
			assert.Equal(t, tc.wantWaiting, s.Waiting())
		})
	}
}

// TestOpenWithNoSentSet guards the inventory when vet cannot open the
// sent set: the audit sends each version as new and the items still go.
func TestOpenWithNoSentSet(t *testing.T) {
	isolateUserConfig(t)
	es := &endpointServer{}
	apiURL := startEndpointServer(t, es)
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, inventory.SentFile(apiURL, "acme.safedep.io", "")), 0o700))

	s, err := inventory.Open(inventory.Options{EndpointID: "ci-runner-1"}, apiURL, apiKeyResult(t), environment.New(), dir, "test", false)
	require.NoError(t, err)
	require.NoError(t, s.Sync(context.Background(), packageAudit(t, map[string][]string{"srv/package-lock.json": {"left-pad"}})))
	require.NoError(t, s.Close())

	es.mu.Lock()
	defer es.mu.Unlock()
	assert.Len(t, es.events, 3)
	assert.Equal(t, map[string]string{"left-pad": "REASON_NEW"}, reasons(es.events))
}

// TestTwoSyncersOnOneStateDirectory guards two audits at the same time,
// such as a manual audit during the scheduled one. Both write and send,
// and SafeDep Cloud folds the copies. One audit can send the events of the
// other, so the other can report a shortfall, and no other error.
func TestTwoSyncersOnOneStateDirectory(t *testing.T) {
	isolateUserConfig(t)
	es := &endpointServer{}
	apiURL := startEndpointServer(t, es)
	dir := t.TempDir()
	a := packageAudit(t, map[string][]string{"srv/package-lock.json": {"a", "b", "c"}})

	creds := apiKeyResult(t)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Go(func() {
			s, err := inventory.Open(inventory.Options{EndpointID: "ci-runner-1"}, apiURL, creds, environment.New(), dir, "test", false)
			if err != nil {
				errs[i] = err
				return
			}
			errs[i] = errors.Join(s.Sync(context.Background(), a), s.Close())
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			assert.Contains(t, err.Error(), "SafeDep Cloud did not confirm")
			assert.NotContains(t, err.Error(), "could not write")
		}
	}

	es.mu.Lock()
	defer es.mu.Unlock()
	counts := map[string]int{}
	for _, ev := range es.events {
		if isPackage(ev) {
			counts[ev.GetVetEvent().GetItemObserved().GetName()]++
		}
	}
	for _, name := range []string{"a", "b", "c"} {
		assert.Positive(t, counts[name], "each version reaches SafeDep Cloud, and two drains of one log can send copies")
	}
}

// TestFullLogStopsTheSightings guards the diagnostic of a full log or a
// full disk: vet stops at the first error and reports one count, not one
// error for each sighting.
func TestFullLogStopsTheSightings(t *testing.T) {
	r := newSightingRun(t)
	tries := 0
	c := &fakeClient{packageErr: endpointsync.ErrWALFull, onPackage: func() { tries++ }}
	err := r.syncer(c).Sync(context.Background(), packageAudit(t, map[string][]string{"srv/package-lock.json": {"a", "b", "c"}}))
	require.Error(t, err)
	assert.Equal(t, 1, tries, "vet stops at the first error of the log")
	assert.Contains(t, err.Error(), "could not write 3 of the 5 events")
	assert.Equal(t, 1, strings.Count(err.Error(), endpointsync.ErrWALFull.Error()), "the message holds the error once")
}

// TestFailedMark guards the inventory when vet cannot write the sent set:
// the audit still sends, and the next audit sends each version again.
func TestFailedMark(t *testing.T) {
	r := newSightingRun(t)
	require.NoError(t, r.set.Close())
	a := packageAudit(t, map[string][]string{"srv/package-lock.json": {"left-pad"}})
	assert.Equal(t, map[string]string{"left-pad": "REASON_NEW"}, r.sync(a))
	assert.Equal(t, map[string]string{"left-pad": "REASON_NEW"}, r.sync(a), "nothing marked the version")
}

// TestMarkInParts guards a stop of a large first audit: vet marks the
// sightings in the sent set each 500 writes, before the end of the audit.
func TestMarkInParts(t *testing.T) {
	r := newSightingRun(t)
	var names []string
	for i := range 501 {
		names = append(names, fmt.Sprintf("p%03d", i))
	}
	marked := -1
	n := 0
	c := &fakeClient{onPackage: func() {
		n++
		if n == 501 {
			sent, err := r.set.Load(context.Background(), "m-1", "alice")
			require.NoError(t, err)
			marked = len(sent)
		}
	}}
	require.NoError(t, r.syncer(c).Sync(context.Background(), packageAudit(t, map[string][]string{"srv/package-lock.json": names})))
	assert.Equal(t, 500, marked, "the first 500 sightings are marked before the last write")
}

// TestSyncPrunesTheSentSet guards the 35 days that SafeDep Cloud holds a
// version: a version that no audit sends for longer leaves the sent set,
// and a later find sends it as new.
func TestSyncPrunesTheSentSet(t *testing.T) {
	r := newSightingRun(t)
	start := r.now
	r.sync(packageAudit(t, map[string][]string{"srv/package-lock.json": {"left-pad", "chalk"}}))
	only := packageAudit(t, map[string][]string{"srv/package-lock.json": {"chalk"}})
	held := func() bool {
		sent, err := r.set.Load(context.Background(), "m-1", "alice")
		require.NoError(t, err)
		_, ok := sent[state.SentVersion{Ecosystem: "ECOSYSTEM_NPM", Name: "left-pad", Version: "1.0.0"}]
		return ok
	}

	r.now = start.Add(35 * 24 * time.Hour)
	r.sync(only)
	assert.True(t, held(), "a row of exactly 35 days stays")

	r.now = start.Add(35*24*time.Hour + time.Minute)
	r.sync(only)
	assert.False(t, held(), "a row of more than 35 days goes")
	assert.Equal(t, map[string]string{"left-pad": "REASON_NEW"}, r.sync(packageAudit(t, map[string][]string{"srv/package-lock.json": {"left-pad", "chalk"}})))
}

// TestSightingsAfterAnEntitlementDenial guards the sightings that a denial
// drops from the log: the next audit that SafeDep Cloud takes sends them
// again, and does not wait for their baseline day.
func TestSightingsAfterAnEntitlementDenial(t *testing.T) {
	r := newSightingRun(t)
	a := packageAudit(t, map[string][]string{"srv/package-lock.json": {"left-pad", "chalk"}})

	err := r.syncer(&fakeClient{syncErr: fmt.Errorf("sync: %w", endpointsync.ErrNotEntitled)}).Sync(context.Background(), a)
	require.Error(t, err)

	assert.Equal(t, map[string]string{"left-pad": "REASON_NEW", "chalk": "REASON_NEW"}, r.sync(a))
}
