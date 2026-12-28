package skills

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/endpoint/inventory"
)

func TestAdapterScanDescendsOnlyOneHiddenLevel(t *testing.T) {
	tmp := t.TempDir()
	skillsDir := filepath.Join(tmp, ".claude", "skills")
	sysDir := filepath.Join(skillsDir, ".system", "builtin-skill")
	require.NoError(t, os.MkdirAll(sysDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(sysDir, "SKILL.md"), []byte("# ok\n"), 0o644))
	// Hidden symlink pointing back to skills/ must not cause repeated descent until ELOOP.
	require.NoError(t, os.Symlink(skillsDir, filepath.Join(skillsDir, ".loop")))
	// Nested hidden directory inside .system must not be descended into.
	require.NoError(t, os.MkdirAll(filepath.Join(skillsDir, ".system", ".nested", "deep"), 0o755))

	var names []string
	err := New().Scan(context.Background(), inventory.ScanConfig{
		HomeDir: tmp,
		Scopes:  []inventory.Scope{inventory.ScopeSystem},
	}, func(item *inventory.Item) error {
		if item.App == "claude-code" {
			names = append(names, item.Name)
		}
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{".system/builtin-skill"}, names)
}
