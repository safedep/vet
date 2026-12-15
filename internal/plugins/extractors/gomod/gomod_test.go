package gomod

import (
	"context"
	"testing"

	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/extractors/scalibr"
)

func TestStdlib(t *testing.T) {
	e, err := New()
	require.NoError(t, err)
	cases := []struct {
		dir  string
		want []string
	}{
		{"directive", []string{"go/golang.org/x/text@0.14.0"}},
		{"toolchain", []string{"go/golang.org/x/text@0.14.0", "go/stdlib@1.23.4"}},
	}
	for _, tc := range cases {
		t.Run(tc.dir, func(t *testing.T) {
			ms, errs := scalibr.ExtractFile(context.Background(), scalibr.File{Root: "testdata/" + tc.dir, Path: "go.mod"}, []filesystem.Extractor{e})
			require.Empty(t, errs)
			require.Len(t, ms, 1)
			var got []string
			for _, p := range ms[0].Packages {
				got = append(got, p.ID.String())
			}
			assert.ElementsMatch(t, tc.want, got)
		})
	}
}

func TestReplaceRecordsTheModuleThatTheCodeImports(t *testing.T) {
	e, err := New()
	require.NoError(t, err)
	ms, errs := scalibr.ExtractFile(context.Background(), scalibr.File{Root: "testdata/replace", Path: "go.mod"}, []filesystem.Extractor{e})
	require.Empty(t, errs)
	require.Len(t, ms, 1)
	got := map[string]string{}
	for _, p := range ms[0].Packages {
		got[p.ID.String()] = p.Replaces
	}
	assert.Equal(t, map[string]string{
		"go/example.com/fork@1.1.0":  "example.com/upstream",
		"go/example.com/plain@1.2.0": "",
	}, got, "a local replacement is no package")
}

// A local replacement of example.com/a and a remote replacement of
// example.com/b by example.com/a v1.0.0 share one name and version. Scalibr
// keeps one of the two at random. The build of example.com/b downloads
// example.com/a, so the scan must report it each time.
func TestReplaceKeepsARemoteTargetThatALocalReplacementShares(t *testing.T) {
	e, err := New()
	require.NoError(t, err)
	for range 100 {
		ms, errs := scalibr.ExtractFile(context.Background(), scalibr.File{Root: "testdata/replace-shared", Path: "go.mod"}, []filesystem.Extractor{e})
		require.Empty(t, errs)
		require.Len(t, ms, 1)
		got := map[string]string{}
		for _, p := range ms[0].Packages {
			got[p.ID.String()] = p.Replaces
		}
		require.Equal(t, map[string]string{"go/example.com/a@1.0.0": "example.com/b"}, got)
	}
}

// A replace for one version wins over a replace for all versions, as in
// the go command. Here both effective replacements are local, so the
// remote target of the replace for all versions is no package.
func TestReplaceForAVersionWinsOverAReplaceForAllVersions(t *testing.T) {
	e, err := New()
	require.NoError(t, err)
	ms, errs := scalibr.ExtractFile(context.Background(), scalibr.File{Root: "testdata/replace-shared-override", Path: "go.mod"}, []filesystem.Extractor{e})
	require.Empty(t, errs)
	for _, m := range ms {
		assert.Empty(t, m.Packages)
	}
}

// example.com/a has no replace, and the local replacement of example.com/b
// takes the name and the version of example.com/a. Scalibr keeps one of the
// two at random. The build downloads example.com/a, so the scan must report
// it each time, with no replace.
func TestReplaceKeepsARequiredModuleThatALocalReplacementShares(t *testing.T) {
	e, err := New()
	require.NoError(t, err)
	for range 100 {
		ms, errs := scalibr.ExtractFile(context.Background(), scalibr.File{Root: "testdata/replace-shared-require", Path: "go.mod"}, []filesystem.Extractor{e})
		require.Empty(t, errs)
		require.Len(t, ms, 1)
		got := map[string]string{}
		for _, p := range ms[0].Packages {
			got[p.ID.String()] = p.Replaces
		}
		require.Equal(t, map[string]string{"go/example.com/a@1.0.0": ""}, got)
	}
}

func TestVendorReplaceRecordsTheModuleThatTheCodeImports(t *testing.T) {
	e, err := NewVendor()
	require.NoError(t, err)
	ms, errs := scalibr.ExtractFile(context.Background(), scalibr.File{Root: "testdata/vendor", Path: "vendor/modules.txt"}, []filesystem.Extractor{e})
	require.Empty(t, errs)
	require.Len(t, ms, 1)
	got := map[string]string{}
	for _, p := range ms[0].Packages {
		got[p.ID.String()] = p.Replaces
	}
	assert.Equal(t, map[string]string{
		"go/example.com/fork@1.1.0":  "example.com/upstream",
		"go/example.com/other@0.3.0": "example.com/noversion",
		"go/example.com/local@1.0.0": "",
		"go/example.com/plain@1.2.0": "",
	}, got)
}
