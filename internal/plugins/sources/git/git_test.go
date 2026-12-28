package git

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/safedep/dry/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/github"
)

func TestRejected(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{transport.ErrAuthenticationRequired, true},
		{fmt.Errorf("clone: %w", transport.ErrAuthorizationFailed), true},
		{transport.ErrRepositoryNotFound, false},
		{errors.New("network is down"), false},
		{nil, false},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, rejected(tc.err), fmt.Sprint(tc.err))
	}
}

func TestRedact(t *testing.T) {
	cases := map[string]string{
		"https://github.com/safedep/vet":                                      "https://github.com/safedep/vet",
		"https://x-access-token:ghp_secret@github.com/safedep/vet":            "https://github.com/safedep/vet",            // trufflehog:ignore
		"https://user:p%40ss@gitlab.example.com/g/r.git#v1.2.0":               "https://gitlab.example.com/g/r.git#v1.2.0", // trufflehog:ignore
		"https://token@github.com":                                            "https://github.com",
		"https://github.com/org/repo@feature":                                 "https://github.com/org/repo@feature",
		"git@github.com:safedep/vet.git":                                      "git@github.com:safedep/vet.git",
		"git+ssh://git@github.com/a/b.git#abc":                                "git+ssh://git@github.com/a/b.git#abc",
		"ssh://git@github.com/a/b.git":                                        "ssh://git@github.com/a/b.git",
		"git+ssh://user:tok@github.com/a/b.git":                               "git+ssh://github.com/a/b.git", // trufflehog:ignore
		"file:///tmp/repo":                                                    "file:///tmp/repo",
		"//user:s3cret@registry.example.com/pkg/-/pkg-1.0.0.tgz":              "//registry.example.com/pkg/-/pkg-1.0.0.tgz", // trufflehog:ignore
		"//registry.example.com/pkg/-/pkg-1.0.0.tgz":                          "//registry.example.com/pkg/-/pkg-1.0.0.tgz",
		"//user:s3cret@registry.example.com/pkg.tgz?next=https://example.com": "//registry.example.com/pkg.tgz?next=https://example.com", // trufflehog:ignore
		"/srv/pkg.tgz": "/srv/pkg.tgz",
		"https://proxy.example/a?source=https://user:tok@host.example/b": "https://proxy.example/a?source=https://host.example/b", // trufflehog:ignore
	}
	for in, want := range cases {
		assert.Equal(t, want, Redact(in), in)
	}
}

// TestRedactText guards the findings that show a line of a manifest. A
// line can hold the URL of a private index or repository with its token.
func TestRedactText(t *testing.T) {
	cases := map[string]string{
		"pkg @ git+https://user:tok@host.example/x/y":                  "pkg @ git+https://host.example/x/y",                 // trufflehog:ignore
		"-i https://user:tok@host.example/simple --trusted-host x":     "-i https://host.example/simple --trusted-host x",    // trufflehog:ignore
		`"b": "git+https://x-access-token:tok@github.com/a/b.git#v1",`: `"b": "git+https://github.com/a/b.git#v1",`,          // trufflehog:ignore
		"two https://a:b@one.example/x and http://c:d@two.example/y":   "two https://one.example/x and http://two.example/y", // trufflehog:ignore
		"requests==2.32.0": "requests==2.32.0",
		"github:me/mylib":  "github:me/mylib",
		"ssh @ git+ssh://git@github.com/a/b.git#sha":                           "ssh @ git+ssh://git@github.com/a/b.git#sha",
		"https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz":                "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz",
		"mail me@example.com":                                                  "mail me@example.com",
		"pkg @ https://proxy.example/a?source=https://user:tok@host.example/b": "pkg @ https://proxy.example/a?source=https://host.example/b", // trufflehog:ignore
	}
	for in, want := range cases {
		assert.Equal(t, want, RedactText(in), in)
	}
}

// TestOriginURL holds the form by which SafeDep Cloud finds the project of
// a scan. A token of the origin must never reach the report.
func TestOriginURL(t *testing.T) {
	cases := map[string]string{
		"https://github.com/acme/app":                            "https://github.com/acme/app",
		"https://github.com/acme/app.git":                        "https://github.com/acme/app",
		"https://x-access-token:ghp_secret@github.com/acme/app/": "https://github.com/acme/app", // trufflehog:ignore
		"http://GitHub.com/acme/app":                             "https://github.com/acme/app",
		"git@github.com:acme/app.git":                            "https://github.com/acme/app",
		"org-123@github.com:acme/app.git":                        "https://github.com/acme/app",
		"ssh://git@gitlab.example.com:2222/acme/app.git":         "https://gitlab.example.com/acme/app",
		"ssh://git@bitbucket.org/acme/app":                       "https://bitbucket.org/acme/app",
		"ssh://git@[2001:db8::1]:2222/acme/app.git":              "https://[2001:db8::1]/acme/app",
		"https://git.example.com/acme/repo%23name.git":           "https://git.example.com/acme/repo%23name",
		"https://gitlab.com/group/subgroup/app.git":              "",
		"https://github.com/acme":                                "",
		"file:///srv/git/acme/app.git":                           "",
		"/srv/git/acme/app.git":                                  "",
		"/srv/git:acme/app":                                      "",
		"C:/acme/app":                                            "",
		"github.com:x-access-token:ghp_secret@acme/app":          "", // trufflehog:ignore
		"": "",
	}
	for in, want := range cases {
		assert.Equal(t, want, OriginURL(in), in)
	}
}

type noToken struct{}

func (noToken) Token(context.Context) (string, error) { return "", github.ErrNoToken }

// recorder is a dry/log Logger that keeps each line.
type recorder struct{ lines *[]string }

func (r recorder) add(msg string, args ...any) {
	*r.lines = append(*r.lines, fmt.Sprintf(msg, args...))
}
func (r recorder) Infof(msg string, args ...any)  { r.add(msg, args...) }
func (r recorder) Warnf(msg string, args ...any)  { r.add(msg, args...) }
func (r recorder) Errorf(msg string, args ...any) { r.add(msg, args...) }
func (r recorder) Debugf(msg string, args ...any) { r.add(msg, args...) }
func (r recorder) Fatalf(msg string, args ...any) { r.add(msg, args...) }
func (r recorder) With(map[string]any) log.Logger { return r }

func TestAuthLogsNoToken(t *testing.T) {
	var lines []string
	log.SetGlobal(recorder{&lines})
	t.Cleanup(func() { log.SetGlobal(log.NewNopLogger()) })

	s := New(Options{Tokens: noToken{}})
	a, err := s.auth(context.Background(), "https://x-access-token:s3cr3t-t0ken@github.com/org/repo.git") // trufflehog:ignore
	require.NoError(t, err)
	assert.Nil(t, a)
	require.NotEmpty(t, lines, "vet logs the anonymous clone")
	for _, l := range lines {
		assert.NotContains(t, l, "s3cr3t-t0ken", "a log line never holds the token of the URL")
	}
}
