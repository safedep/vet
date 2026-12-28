package ci

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func githubEnv(event, eventFile string) func(string) string {
	env := map[string]string{
		"GITHUB_ACTIONS":    "true",
		"GITHUB_REPOSITORY": "acme/app",
		"GITHUB_SERVER_URL": "https://github.com",
		"GITHUB_API_URL":    "https://api.github.com",
		"GITHUB_RUN_ID":     "99",
		"GITHUB_EVENT_NAME": event,
		"GITHUB_EVENT_PATH": filepath.Join("testdata", eventFile),
	}
	return func(k string) string { return env[k] }
}

func TestDetect(t *testing.T) {
	cases := []struct {
		name       string
		env        func(string) string
		wantOK     bool
		wantChange *Change
	}{
		{name: "no CI", env: func(string) string { return "" }},
		{
			name: "pull request", env: githubEnv("pull_request", "pull_request.json"), wantOK: true,
			wantChange: &Change{Number: 482, BaseSHA: "1111111111111111111111111111111111111111", HeadSHA: "2222222222222222222222222222222222222222", HeadRepository: "acme/app"},
		},
		{
			name: "fork", env: githubEnv("pull_request", "fork.json"), wantOK: true,
			wantChange: &Change{Number: 7, BaseSHA: "1111111111111111111111111111111111111111", HeadSHA: "3333333333333333333333333333333333333333", HeadRepository: "someone/app", Fork: true},
		},
		{
			name: "private fork with a deleted repository", env: githubEnv("pull_request", "private-fork.json"), wantOK: true,
			wantChange: &Change{Number: 8, BaseSHA: "1111111111111111111111111111111111111111", HeadSHA: "4444444444444444444444444444444444444444", Fork: true, Private: true},
		},
		{name: "push", env: githubEnv("push", "push.json"), wantOK: true},
		{name: "schedule", env: githubEnv("schedule", "push.json"), wantOK: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, ok, err := Detect(tc.env)
			require.NoError(t, err)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.wantChange, c.Change)
			if ok {
				assert.Equal(t, PlatformGitHub, c.Platform)
				assert.Equal(t, "https://github.com/acme/app/actions/runs/99", c.RunURL)
			}
		})
	}
}

// TestDetectRefOfABranchOrATag holds the ref that names the version of a
// scan in SafeDep Cloud when the checkout has a detached HEAD. The merge ref
// of a pull request names no version. The ref of pull_request_target names
// the base branch, also when vet cannot read the event.
func TestDetectRefOfABranchOrATag(t *testing.T) {
	cases := []struct{ event, file, ref, want string }{
		{event: "push", file: "push.json", ref: "refs/heads/main", want: "refs/heads/main"},
		{event: "push", file: "push.json", ref: "refs/tags/v1.2.0", want: "refs/tags/v1.2.0"},
		{event: "push", file: "push.json", ref: "refs/pull/7/merge"},
		{event: "push", file: "push.json", ref: ""},
		{event: "pull_request_target", file: "missing.json", ref: "refs/heads/main"},
	}
	for _, tc := range cases {
		t.Run(tc.event+" "+tc.ref, func(t *testing.T) {
			env := githubEnv(tc.event, tc.file)
			c, ok, _ := Detect(func(k string) string {
				if k == "GITHUB_REF" {
					return tc.ref
				}
				return env(k)
			})
			require.True(t, ok)
			assert.Equal(t, tc.want, c.Ref)
		})
	}
}

func TestDetectBadEvent(t *testing.T) {
	_, ok, err := Detect(githubEnv("pull_request", "missing.json"))
	assert.True(t, ok)
	assert.ErrorContains(t, err, "read the GitHub event")
}

func TestSetOutput(t *testing.T) {
	out := filepath.Join(t.TempDir(), "output")
	require.NoError(t, os.WriteFile(out, []byte("gate=pass\n"), 0o600))
	c := Context{Output: out}
	require.NoError(t, c.SetOutput("comment-url", "https://github.com/acme/app/pull/1#issuecomment-1"))
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Equal(t, "gate=pass\ncomment-url=https://github.com/acme/app/pull/1#issuecomment-1\n", string(got))

	assert.ErrorContains(t, c.SetOutput("x", "a\nb=c"), "line break")
	assert.NoError(t, Context{}.SetOutput("x", "y"), "a run with no output file")
}
