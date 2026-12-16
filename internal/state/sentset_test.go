package state_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/state"
)

func openSentSet(t *testing.T, dir string) *state.SentSet {
	t.Helper()
	s, err := state.OpenSentSet(context.Background(), dir, "inventory-sent-test.db")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func row(name, digest string, at time.Time) state.SentRow {
	return state.SentRow{
		SentVersion: state.SentVersion{Ecosystem: "ECOSYSTEM_NPM", Name: name, Version: "1.0.0"},
		Sent:        state.Sent{Digest: digest, SentAt: at},
	}
}

func TestSentSetMarkAndLoad(t *testing.T) {
	ctx := context.Background()
	at := time.UnixMilli(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMilli())
	s := openSentSet(t, t.TempDir())

	require.NoError(t, s.Mark(ctx, "m-1", "alice", []state.SentRow{row("a", "d1", at), row("b", "d1", at)}))
	require.NoError(t, s.Mark(ctx, "m-1", "alice", []state.SentRow{row("a", "d2", at.Add(time.Hour))}))
	require.NoError(t, s.Mark(ctx, "m-1", "root", []state.SentRow{row("c", "d1", at)}))
	require.NoError(t, s.Mark(ctx, "m-2", "alice", []state.SentRow{row("d", "d1", at)}))

	got, err := s.Load(ctx, "m-1", "alice")
	require.NoError(t, err)
	assert.Equal(t, map[state.SentVersion]state.Sent{
		row("a", "", at).SentVersion: {Digest: "d2", SentAt: at.Add(time.Hour)},
		row("b", "", at).SentVersion: {Digest: "d1", SentAt: at},
	}, got, "a mark replaces the row of the version, and each endpoint and scope has its own rows")
}

func TestSentSetPruneEveryEndpointAndScope(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	old := now.Add(-36 * 24 * time.Hour)
	s := openSentSet(t, t.TempDir())
	require.NoError(t, s.Mark(ctx, "m-1", "alice", []state.SentRow{row("old", "d", old), row("new", "d", now)}))
	require.NoError(t, s.Mark(ctx, "m-gone", "bob", []state.SentRow{row("old", "d", old)}))

	n, err := s.Prune(ctx, now.Add(-35*24*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, int64(2), n)
	for _, k := range [][2]string{{"m-1", "alice"}, {"m-gone", "bob"}} {
		got, err := s.Load(ctx, k[0], k[1])
		require.NoError(t, err)
		assert.NotContains(t, got, row("old", "", now).SentVersion, "%s %s", k[0], k[1])
	}
}

func TestSentSetFileIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no file mode bits")
	}
	dir := t.TempDir()
	openSentSet(t, dir)
	info, err := os.Stat(filepath.Join(dir, "inventory-sent-test.db"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the sent set names the packages of each user")
}

func TestSentSetForgetEachScopeOfTheEndpoint(t *testing.T) {
	ctx := context.Background()
	at := time.UnixMilli(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMilli())
	s := openSentSet(t, t.TempDir())
	require.NoError(t, s.Mark(ctx, "m-1", "alice", []state.SentRow{row("a", "d", at)}))
	require.NoError(t, s.Mark(ctx, "m-1", "root", []state.SentRow{row("b", "d", at)}))
	require.NoError(t, s.Mark(ctx, "m-2", "alice", []state.SentRow{row("c", "d", at)}))

	require.NoError(t, s.Forget(ctx, "m-1"))

	for _, scope := range []string{"alice", "root"} {
		got, err := s.Load(ctx, "m-1", scope)
		require.NoError(t, err)
		assert.Empty(t, got, scope)
	}
	got, err := s.Load(ctx, "m-2", "alice")
	require.NoError(t, err)
	assert.Len(t, got, 1, "another endpoint keeps its rows")
}
