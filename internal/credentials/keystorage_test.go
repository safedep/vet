package credentials

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/usefulerror"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sharedFiles are the files of the SafeDep CLI in a test home: the user
// cloud file and the plaintext key file.
type sharedFiles struct {
	cloudFile string
	keyFile   string
}

// isolateUserDirs points the user config and state directories at a
// temporary home on each OS, and clears the SafeDep variables. The test
// then reads no file of the host.
func isolateUserDirs(t *testing.T) sharedFiles {
	t.Helper()
	home := t.TempDir()
	state := filepath.Join(home, ".local", "state")
	for k, v := range map[string]string{
		"HOME":            home,
		"USERPROFILE":     home,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
		"XDG_STATE_HOME":  state,
		"AppData":         filepath.Join(home, "AppData", "Roaming"),
		"LocalAppData":    filepath.Join(home, "AppData", "Local"),
	} {
		t.Setenv(k, v)
	}
	for _, k := range []string{"SAFEDEP_API_KEY", "SAFEDEP_TENANT_ID", "SAFEDEP_PROFILE"} {
		t.Setenv(k, "")
	}
	cloudFile, err := cloud.UserCloudFilePath()
	require.NoError(t, err)
	return sharedFiles{cloudFile: cloudFile, keyFile: filepath.Join(state, "safedep", "creds.json")}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

// cliKeyFile is the plaintext key file that the SafeDep CLI writes with
// cloud.key_storage set to file.
const cliKeyFile = `{"version": 1, "secrets": {
  "default/api_key": {"Value": "sk_cli_file"},
  "default/tenant_domain": {"Value": "acme.safedep.io"}
}}`

// TestResolveReadsTheKeyStorageOfTheUserCloudFile guards the shared sign-in
// on a machine with no OS keychain. The SafeDep CLI saves the key in its
// plaintext file and writes cloud.key_storage: file. vet must find the key
// there with no setting of its own, or the endpoint audit runs anonymously
// and sends no inventory. A broken user cloud file must name the file, not
// look like a missing sign-in.
func TestResolveReadsTheKeyStorageOfTheUserCloudFile(t *testing.T) {
	cases := []struct {
		name      string
		cloudFile string
		keyFile   string
		keyDir    bool
		opts      Options
		env       map[string]string
		wantKey   string
		wantCode  string
		// wantReason is the end of the message of a user cloud file error.
		wantReason string
		// wantKeyFilePath says that the message names the key file.
		wantKeyFilePath bool
	}{
		{
			name:      "key storage file reads the key file of the SafeDep CLI",
			cloudFile: "cloud:\n  key_storage: file\n",
			keyFile:   cliKeyFile,
			wantKey:   "sk_cli_file",
		},
		{
			name:      "the fallback does not change key storage file",
			cloudFile: "cloud:\n  key_storage: file\n",
			keyFile:   cliKeyFile,
			opts:      Options{Fallback: true},
			wantKey:   "sk_cli_file",
		},
		{
			name:      "cloud.keychain_file replaces the key file of the SafeDep CLI",
			cloudFile: "cloud:\n  key_storage: file\n",
			keyFile:   cliKeyFile,
			opts:      Options{File: "vet-keychain.json"},
		},
		{
			name:      "an unknown key storage names the user cloud file",
			cloudFile: "cloud:\n  key_storage: vault\n",
			keyFile:   cliKeyFile,
			wantCode:  CodeUserCloudFile,
		},
		{
			name:       "a user cloud file that does not parse names the file and the position",
			cloudFile:  "cloud: [",
			wantCode:   CodeUserCloudFile,
			wantReason: " is not valid YAML at line 1, column 8",
		},
		{
			name:      "a parse error does not quote the user cloud file",
			cloudFile: "cloud:\n  key_storage: file\n  api_key: \"sk_pasted_secret\n",
			wantCode:  CodeUserCloudFile,
		},
		{
			name:      "a key pasted as the key storage is not in the error",
			cloudFile: "cloud:\n  key_storage: sk_pasted_secret\n",
			wantCode:  CodeUserCloudFile,
		},
		{
			name:      "a YAML error that names a part of the file is not in the error",
			cloudFile: "cloud:\n  key_storage: *sk_pasted_secret\n",
			wantCode:  CodeUserCloudFile,
		},
		{
			name:      "a key storage of the wrong type is not in the error",
			cloudFile: "cloud:\n  key_storage: [sk_pasted_secret]\n",
			wantCode:  CodeUserCloudFile,
		},
		{
			name:      "a merge alias that names a part of the file is not in the error",
			cloudFile: "<<: *sk_pasted_secret\ncloud:\n  key_storage: file\n",
			wantCode:  CodeUserCloudFile,
		},
		{
			name:      "cloud.keychain_file does not read a broken user cloud file",
			cloudFile: "cloud: [",
			opts:      Options{File: "vet-keychain.json"},
		},
		{
			name:      "a key file that does not parse stops the run",
			cloudFile: "cloud:\n  key_storage: file\n",
			keyFile:   "{sk_pasted_secret",
			wantCode:  CodeKeyFile,
		},
		{
			name:            "a key file with a null secret stops the run",
			cloudFile:       "cloud:\n  key_storage: file\n",
			keyFile:         `{"version": 1, "secrets": {"default/api_key": null, "ci/api_key": {"Value": "sk_pasted_secret"}}}`,
			wantCode:        CodeKeyFile,
			wantKeyFilePath: true,
		},
		{
			name:      "a key file that vet cannot read stops the run",
			cloudFile: "cloud:\n  key_storage: file\n",
			keyDir:    true,
			wantCode:  CodeKeyFile,
		},
		{
			name:      "no key file is no credentials",
			cloudFile: "cloud:\n  key_storage: file\n",
		},
		{
			name:      "credentials in the environment do not need the user cloud file",
			cloudFile: "cloud:\n  key_storage: vault\n",
			env:       map[string]string{"SAFEDEP_API_KEY": "sk_env", "SAFEDEP_TENANT_ID": "env.safedep.io"},
			wantKey:   "sk_env",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := isolateUserDirs(t)
			writeFile(t, files.cloudFile, tc.cloudFile)
			if tc.keyFile != "" {
				writeFile(t, files.keyFile, tc.keyFile)
			}
			if tc.keyDir {
				require.NoError(t, os.MkdirAll(files.keyFile, 0o700))
			}
			if tc.opts.File != "" {
				tc.opts.File = filepath.Join(t.TempDir(), tc.opts.File)
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}

			res, err := Resolve(tc.opts)
			if tc.wantCode != "" {
				require.Error(t, err)
				ue, ok := usefulerror.AsUsefulError(err)
				require.True(t, ok)
				assert.Equal(t, tc.wantCode, ue.Code())
				for _, text := range []string{ue.HumanError(), err.Error()} {
					assert.NotContains(t, text, "sk_pasted_secret", "the error quotes no line of the file")
				}
				if tc.wantCode == CodeUserCloudFile {
					assert.Contains(t, ue.HumanError(), "the user cloud file is not valid: "+files.cloudFile+tc.wantReason)
					assert.Equal(t, HelpUserCloudFile, ue.Help())
					assert.ErrorIs(t, err, cloud.ErrInvalidUserCloudFile)
				}
				if tc.wantKeyFilePath {
					assert.Contains(t, ue.HumanError(), files.keyFile, "the error names the key file")
				}
				return
			}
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

// TestLoginSavesTheKeyWhereTheUserCloudFileSays guards the other side of
// the shared sign-in: a key that vet auth login saves with key storage
// file goes to the key file of the SafeDep CLI, where pmg and the CLI read
// it. A broken user cloud file stops the login and names the file.
func TestLoginSavesTheKeyWhereTheUserCloudFileSays(t *testing.T) {
	files := isolateUserDirs(t)
	writeFile(t, files.cloudFile, "cloud:\n  key_storage: file\n")

	_, err := Login(Options{}, "sk_login_1234", "acme.safedep.io")
	require.NoError(t, err)
	assert.FileExists(t, files.keyFile)

	st, err := StatusOf(Options{})
	require.NoError(t, err)
	assert.Equal(t, "keychain", st.APIKey)
	assert.Equal(t, "1234", st.KeyHint)
	assert.Equal(t, "acme.safedep.io", st.Tenant)

	writeFile(t, files.cloudFile, "cloud:\n  key_storage: vault\n")
	for name, op := range map[string]func() error{
		"login":  func() error { _, err := Login(Options{}, "sk_login_5678", "acme.safedep.io"); return err },
		"logout": func() error { _, err := Logout(Options{}); return err },
	} {
		t.Run(name, func(t *testing.T) {
			err := op()
			ue, ok := usefulerror.AsUsefulError(err)
			require.True(t, ok, "error: %v", err)
			assert.Equal(t, CodeUserCloudFile, ue.Code())
			assert.Contains(t, ue.HumanError(), files.cloudFile)
		})
	}
}

// TestStatusWarnsOfABrokenUserCloudFile guards auth status with the API key
// in the environment. The key works with no user cloud file, but the user
// must still see why vet cannot read the keychain profile. The warning goes
// to the JSON of auth status, so it quotes no line of the file.
func TestStatusWarnsOfABrokenUserCloudFile(t *testing.T) {
	cases := []struct {
		name      string
		cloudFile string
	}{
		{"a parse error", "cloud:\n  key_storage: keychain\n  api_key: \"sk_pasted_secret\n"},
		{"a merge alias", "<<: *sk_pasted_secret\ncloud:\n  key_storage: keychain\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := isolateUserDirs(t)
			writeFile(t, files.cloudFile, tc.cloudFile)
			t.Setenv("SAFEDEP_API_KEY", "sk_env_4321")
			t.Setenv("SAFEDEP_TENANT_ID", "env.safedep.io")

			st, err := StatusOf(Options{})
			require.NoError(t, err)
			assert.Equal(t, "environment", st.APIKey)
			assert.Contains(t, st.Warning, "the user cloud file is not valid: "+files.cloudFile)
			assert.NotContains(t, st.Warning, "sk_pasted_secret")
		})
	}
}
