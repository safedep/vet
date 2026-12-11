package credentials

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestKeyStorageKeychainNeverReadsTheKeyFile guards the choice of a user
// who keeps the key in the OS keychain. With key storage keychain, vet
// must not read the plaintext key file, even when the file holds a key.
// Only cloud.insecure_keychain_fallback lets vet use the file, and only
// when the machine has no OS keychain. The test runs on Linux, where an
// unreachable D-Bus session bus makes the OS keychain unavailable, so it
// never reads the keychain of the host.
func TestKeyStorageKeychainNeverReadsTheKeyFile(t *testing.T) {
	cases := []struct {
		name      string
		cloudFile string
		fallback  bool
		wantKey   string
	}{
		{name: "key storage keychain", cloudFile: "cloud:\n  key_storage: keychain\n"},
		{name: "no key storage", cloudFile: "cloud:\n  tenant: acme.safedep.io\n"},
		{name: "no user cloud file"},
		{name: "the fallback reads the key file", cloudFile: "cloud:\n  key_storage: keychain\n", fallback: true, wantKey: "sk_cli_file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := isolateUserDirs(t)
			t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "no-bus"))
			if tc.cloudFile != "" {
				writeFile(t, files.cloudFile, tc.cloudFile)
			}
			writeFile(t, files.keyFile, sharedKeyFile)

			res, err := Resolve(Options{Fallback: tc.fallback})
			require.NoError(t, err)
			if tc.wantKey == "" {
				assert.True(t, res.Anonymous())
				return
			}
			require.False(t, res.Anonymous())
			key, err := res.Credentials.GetAPIKey()
			require.NoError(t, err)
			assert.Equal(t, tc.wantKey, key)
		})
	}
}
