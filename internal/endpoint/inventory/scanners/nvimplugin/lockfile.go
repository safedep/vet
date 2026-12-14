package nvimplugin

import (
	"encoding/json"
	"errors"
	"io/fs"

	"github.com/safedep/vet/v2/internal/endpoint/inventory"
)

// lockEntry is one plugin's pinned state in lazy-lock.json. The lock file
// records only commit and branch, not the repository (the key is the
// plugin display name, not owner/repo).
type lockEntry struct {
	Commit string `json:"commit"`
	Branch string `json:"branch"`
}

// readLockfile parses lazy-lock.json, keyed by plugin display name. A
// missing file returns (nil, nil) — an unsynced config is not an error. A
// malformed file returns an error so the caller can record it while still
// emitting installed clones as undeclared.
func readLockfile(files inventory.Files, path string) (map[string]lockEntry, error) {
	data, err := files.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	var lock map[string]lockEntry
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	return lock, nil
}
