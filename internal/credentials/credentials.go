// Package credentials resolves the SafeDep Cloud credentials of a run
// through dry/cloud, which pmg and the safedep cli share. vet works with no
// credentials: anonymous use is the default (decisions D11).
package credentials

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
)

// CodeIncomplete is the error code of a half credential. The command exits
// with code 2.
const CodeIncomplete = "credentials_incomplete"

// HelpIncomplete tells the user how to fix a half credential.
const HelpIncomplete = "Set both SAFEDEP_API_KEY and SAFEDEP_TENANT_ID, or neither, or run vet auth login. " +
	"In GitHub Actions, SAFEDEP_TENANT_ID with the job permission id-token: write needs no API key."

// CodeUserCloudFile is the error code of a user cloud file that vet cannot
// read. The command exits with code 2.
const CodeUserCloudFile = "credentials_user_cloud_file_invalid"

// HelpUserCloudFile tells the user how to fix the user cloud file.
const HelpUserCloudFile = "The SafeDep CLI writes the user cloud file. Set cloud.key_storage in it to keychain or file, " +
	"or remove the file. A newer SafeDep CLI can write a key_storage value that this vet does not know. " +
	"Each scan then stops until you update vet or set SAFEDEP_API_KEY and SAFEDEP_TENANT_ID in the environment."

// CodeKeyFile is the error code of a plaintext key file that vet cannot
// read when cloud.key_storage is file. The command exits with code 2.
const CodeKeyFile = "credentials_key_file_invalid"

// HelpKeyFile tells the user how to fix the plaintext key file.
const HelpKeyFile = "Remove the plaintext key file of the SafeDep CLI (safedep/creds.json in the user state directory), " +
	"then run vet auth login to save the key again."

// userCloudFileError names the user cloud file and its path when err
// comes from it. The file tells vet where the shared credential is. Without
// this error, vet would run anonymously and ask the user to sign in, and
// the user would not find the file to fix.
func userCloudFileError(err error) error {
	detail := userCloudFileDetail(err)
	msg := "vet cannot find the SafeDep credential, because the user cloud file is not valid: " + detail
	return usefulerror.NewUsefulError().
		Wrap(fmt.Errorf("%w: %s", cloud.ErrInvalidUserCloudFile, detail)).
		WithCode(CodeUserCloudFile).
		WithHumanError(msg).
		WithHelp(HelpUserCloudFile).
		WithMsg(msg)
}

// userCloudFileDetail says what is wrong with the user cloud file: its path
// and a reason that holds no text of the file. The file can hold a pasted
// secret, and the message goes to CI logs and to the JSON of vet auth
// status. The error of dry quotes an unknown cloud.key_storage value, and a
// YAML error can quote a name from the file, so vet replaces both reasons.
// vet keeps only the errors of dry that hold the path and an error of the
// OS. Any other reason becomes a fixed text.
func userCloudFileDetail(err error) string {
	detail := err.Error()
	if _, rerr := cloud.ReadKeyStorage(); errors.Is(rerr, cloud.ErrInvalidUserCloudFile) {
		detail = strings.TrimPrefix(rerr.Error(), cloud.ErrInvalidUserCloudFile.Error()+": ")
	}
	first, _, _ := strings.Cut(detail, "\n")
	first = strings.TrimSpace(first)
	path, perr := cloud.UserCloudFilePath()
	if perr != nil {
		path = "the user cloud file"
	}
	if strings.Contains(first, "cloud.key_storage is ") {
		return path + `: cloud.key_storage is not "keychain" or "file"`
	}
	if m := yamlErrorPosition.FindStringSubmatch(first); m != nil {
		return path + ": the file is not valid YAML at line " + m[1] + ", column " + m[2]
	}
	if strings.HasPrefix(first, "failed to read "+path+": ") ||
		first == path+" is not a regular file" ||
		strings.HasPrefix(first, path+" is larger than ") {
		return first
	}
	return path + ": the file is not valid YAML"
}

// yamlErrorPosition finds the position that starts the message of a YAML
// error, as in "[2:17] mapping value is not allowed".
var yamlErrorPosition = regexp.MustCompile(`: \[(\d+):(\d+)\] `)

// keyFileError reports a plaintext key file that vet cannot read when the
// user cloud file says that the key is in it. Without this error, vet runs
// anonymously with a warning and exits 0, and the audit sends nothing.
func keyFileError(err error) error {
	msg := fmt.Sprintf("vet cannot read the SafeDep key, because cloud.key_storage is file and the plaintext key file of the SafeDep CLI is not valid. The error is: %v", err)
	return usefulerror.NewUsefulError().
		Wrap(err).
		WithCode(CodeKeyFile).
		WithHumanError(msg).
		WithHelp(HelpKeyFile).
		WithMsg(msg)
}

// keyStorageIsFile reports whether the user cloud file keeps the key in the
// plaintext file of the SafeDep CLI.
func keyStorageIsFile() bool {
	storage, err := cloud.ReadKeyStorage()
	return err == nil && storage == cloud.KeyStorageFile
}

// Result is the outcome of Resolve.
type Result struct {
	// Credentials is nil for an anonymous run.
	Credentials *cloud.Credentials
	// Profile is the keychain profile that vet read.
	Profile string
	// Warning explains why vet runs anonymously when a keychain failed.
	Warning string

	// refused is true when the workload identity exchange failed.
	refused bool
}

// Anonymous reports whether the run has no credentials.
func (r *Result) Anonymous() bool { return r.Credentials == nil }

// Source names where the credentials came from: environment, keychain,
// workload identity, or anonymous.
func (r *Result) Source() string {
	if r.Anonymous() {
		return "anonymous"
	}
	return r.Credentials.Source().String()
}

// TenantDomain returns the tenant of the credentials, or "".
func (r *Result) TenantDomain() string {
	if r.Anonymous() {
		return ""
	}
	d, err := r.Credentials.GetTenantDomain()
	if err != nil {
		return ""
	}
	return d
}

// Workload returns the workload credential of a run that exchanges the
// workload identity of its CI job. It has no fixed API key. It sends its
// credential on each gRPC call and refreshes it before it expires.
func (r *Result) Workload() (*cloud.RefreshingWorkloadCredential, bool) {
	if r.Anonymous() {
		return nil, false
	}
	return r.Credentials.Workload()
}

// Exchange runs the first workload identity exchange of the run, before
// the scan calls SafeDep Cloud. When the exchange fails, Refused is true
// and the run makes no more calls with the credentials. Without this, each
// call of the scan fails with the same error and starts a new exchange
// when the previous error expires. A run with other credentials makes no
// call.
func (r *Result) Exchange(ctx context.Context) error {
	w, ok := r.Workload()
	if !ok {
		return nil
	}
	if _, err := w.AccessToken(ctx); err != nil {
		r.refused = true
		return err
	}
	return nil
}

// Refused reports whether the workload identity exchange of the run failed.
func (r *Result) Refused() bool { return r.refused }

// Revoke revokes the workload credential of the run, so that the
// credential does not outlive the run. A run with other credentials makes
// no call.
func (r *Result) Revoke(ctx context.Context) error {
	w, ok := r.Workload()
	if !ok {
		return nil
	}
	return w.Revoke(ctx)
}

// WorkloadEndpointID returns the endpoint id that SafeDep Cloud gives the
// workload credential of a GitHub Actions job: "gh:" and the repository.
// SafeDep Cloud refuses an endpoint with another machine id under a
// workload credential, so a configured endpoint id does not apply.
func WorkloadEndpointID(getenv func(string) string) (string, error) {
	repo := getenv("GITHUB_REPOSITORY")
	if repo == "" {
		return "", errors.New("vet could not name the endpoint of the workload credential, because GITHUB_REPOSITORY is not set")
	}
	return "gh:" + repo, nil
}

// Options are the inputs of Resolve.
type Options struct {
	// Profile is the --profile flag or the cloud.profile key. Empty means
	// SAFEDEP_PROFILE, then "default".
	Profile string
	// Resolver replaces the dry/cloud default resolver, for tests.
	Resolver cloud.CredentialResolver
	// KeychainOptions pass through to the dry/cloud resolver.
	KeychainOptions []cloud.KeychainOption
	// Fallback is cloud.insecure_keychain_fallback. With cloud.key_storage
	// "keychain" in the user cloud file, it lets vet use the plaintext file
	// of the SafeDep CLI when the machine has no OS keychain. With "file",
	// vet uses only that file, and Fallback has no effect.
	Fallback bool
	// File is cloud.keychain_file. It replaces the OS keychain and the
	// plaintext file of the SafeDep CLI, and vet then does not read the user
	// cloud file.
	File string
}

// FromConfig returns the options of the cloud section of the config.
func FromConfig(profile string, fallback bool, file string) Options {
	return Options{Profile: profile, Fallback: fallback, File: file}
}

// keychainOptions returns the dry/cloud options of a profile.
func (o Options) keychainOptions(profile string) []cloud.KeychainOption {
	kopts := append([]cloud.KeychainOption{cloud.WithProfile(profile)}, o.KeychainOptions...)
	switch {
	case o.File != "":
		kopts = append(kopts, cloud.WithKeychainHandle(newFileKeychain(o.File)))
	case o.Fallback:
		kopts = append(kopts, cloud.WithInsecureFileFallback())
	}
	return kopts
}

// Resolve reads the API key credentials from the environment, then from the
// keychain profile. SAFEDEP_TENANT_ID with no SAFEDEP_API_KEY in a CI job
// with a workload identity selects the workload identity exchange. No
// credentials is not an error: the run is anonymous.
//
// cloud.key_storage in the user cloud file of the SafeDep CLI says where
// the keychain profile is: in the OS keychain, or in the plaintext file of
// the SafeDep CLI. A user cloud file that vet cannot read is an error.
func Resolve(opts Options) (*Result, error) {
	profile := cloud.ResolveProfile(opts.Profile)
	res := &Result{Profile: profile}

	resolver := opts.Resolver
	if resolver == nil {
		r, err := cloud.NewDefaultCredentialResolver(cloud.CredentialTypeAPIKey, opts.keychainOptions(profile)...)
		if err != nil {
			return nil, fmt.Errorf("create credential resolver: %w", err)
		}
		defer func() {
			if cerr := r.Close(); cerr != nil {
				log.Warnf("close credential resolver: %v", cerr)
			}
		}()
		resolver = r
	}

	creds, err := resolver.Resolve()
	switch {
	case err == nil:
		res.Credentials = creds
		return res, nil
	case errors.Is(err, cloud.ErrIncompleteCredentials):
		return nil, usefulerror.NewUsefulError().
			WithCode(CodeIncomplete).
			WithHumanError(err.Error()).
			WithHelp(HelpIncomplete).
			WithMsg(err.Error())
	case errors.Is(err, cloud.ErrMissingCredentials):
		return res, nil
	case errors.Is(err, cloud.ErrInvalidUserCloudFile):
		return nil, userCloudFileError(err)
	case opts.File == "" && keyStorageIsFile():
		return nil, keyFileError(err)
	default:
		res.Warning = fmt.Sprintf("vet runs anonymously: %v", err)
		return res, nil
	}
}
