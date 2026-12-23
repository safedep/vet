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
				assert.Equal(t, "https://github.com/acme/app", c.RepositoryURL)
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

// TestDetectOtherPlatforms holds the run of each CI platform other than
// GitHub Actions: the page of the run, the branch or the tag, and the
// pull request. SafeDep Cloud names the version of a scan by them. A pull
// request run has no ref, because its branch is not the version.
func TestDetectOtherPlatforms(t *testing.T) {
	type row struct {
		name   string
		env    map[string]string
		runURL string
		ref    string
		pr     int
	}
	tables := []struct {
		platform Platform
		base     map[string]string
		repoURL  string
		rows     []row
	}{
		{
			platform: PlatformGitLab, repoURL: "https://gitlab.com/acme/app",
			base: map[string]string{"GITLAB_CI": "true", "CI_PIPELINE_URL": "https://gitlab.com/acme/app/-/pipelines/7", "CI_PROJECT_URL": "https://gitlab.com/acme/app"},
			rows: []row{
				{"a branch", map[string]string{"CI_COMMIT_BRANCH": "main"}, "https://gitlab.com/acme/app/-/pipelines/7", "refs/heads/main", 0},
				{"a tag", map[string]string{"CI_COMMIT_TAG": "v1.2.0"}, "https://gitlab.com/acme/app/-/pipelines/7", "refs/tags/v1.2.0", 0},
				{"a merge request", map[string]string{"CI_MERGE_REQUEST_IID": "12"}, "https://gitlab.com/acme/app/-/pipelines/7", "", 12},
			},
		},
		{
			platform: PlatformJenkins, repoURL: "https://github.com/acme/app.git",
			base: map[string]string{"JENKINS_URL": "https://ci.example.com/", "BUILD_URL": "https://ci.example.com/job/app/5/", "GIT_URL": "https://github.com/acme/app.git"},
			rows: []row{
				{"a branch", map[string]string{"BRANCH_NAME": "main"}, "https://ci.example.com/job/app/5/", "refs/heads/main", 0},
				{"a tag", map[string]string{"BRANCH_NAME": "v1.2.0", "TAG_NAME": "v1.2.0"}, "https://ci.example.com/job/app/5/", "refs/tags/v1.2.0", 0},
				{"a pull request", map[string]string{"BRANCH_NAME": "PR-34", "CHANGE_ID": "34"}, "https://ci.example.com/job/app/5/", "", 34},
				{"a pull request whose id is not a number", map[string]string{"BRANCH_NAME": "PR-x", "CHANGE_ID": "x"}, "https://ci.example.com/job/app/5/", "", 0},
				{"a job with no branch", nil, "https://ci.example.com/job/app/5/", "", 0},
			},
		},
		{
			platform: PlatformAzure, repoURL: "https://dev.azure.com/acme/Web%20App/_git/app",
			base: map[string]string{
				"TF_BUILD": "True", "SYSTEM_COLLECTIONURI": "https://dev.azure.com/acme/", "SYSTEM_TEAMPROJECT": "Web App",
				"BUILD_BUILDID": "42", "BUILD_REPOSITORY_URI": "https://dev.azure.com/acme/Web%20App/_git/app",
			},
			rows: []row{
				{"a branch", map[string]string{"BUILD_SOURCEBRANCH": "refs/heads/main"}, "https://dev.azure.com/acme/Web%20App/_build/results?buildId=42", "refs/heads/main", 0},
				{"a tag", map[string]string{"BUILD_SOURCEBRANCH": "refs/tags/v1.2.0"}, "https://dev.azure.com/acme/Web%20App/_build/results?buildId=42", "refs/tags/v1.2.0", 0},
				{"a pull request", map[string]string{"BUILD_SOURCEBRANCH": "refs/pull/56/merge", "SYSTEM_PULLREQUEST_PULLREQUESTID": "56"}, "https://dev.azure.com/acme/Web%20App/_build/results?buildId=42", "", 56},
				{
					"a pull request of a GitHub repository",
					map[string]string{"BUILD_SOURCEBRANCH": "refs/pull/78/merge", "SYSTEM_PULLREQUEST_PULLREQUESTID": "987654", "SYSTEM_PULLREQUEST_PULLREQUESTNUMBER": "78"},
					"https://dev.azure.com/acme/Web%20App/_build/results?buildId=42", "", 78,
				},
			},
		},
		{
			platform: PlatformBuildkite, repoURL: "git@github.com:acme/app.git",
			base: map[string]string{"BUILDKITE": "true", "BUILDKITE_BUILD_URL": "https://buildkite.com/acme/app/builds/9", "BUILDKITE_REPO": "git@github.com:acme/app.git"},
			rows: []row{
				{"a branch", map[string]string{"BUILDKITE_BRANCH": "main", "BUILDKITE_PULL_REQUEST": "false"}, "https://buildkite.com/acme/app/builds/9", "refs/heads/main", 0},
				{"a tag", map[string]string{"BUILDKITE_BRANCH": "v1.2.0", "BUILDKITE_TAG": "v1.2.0", "BUILDKITE_PULL_REQUEST": "false"}, "https://buildkite.com/acme/app/builds/9", "refs/tags/v1.2.0", 0},
				{"a pull request", map[string]string{"BUILDKITE_BRANCH": "feature", "BUILDKITE_PULL_REQUEST": "90"}, "https://buildkite.com/acme/app/builds/9", "", 90},
			},
		},
	}
	for _, tb := range tables {
		for _, r := range tb.rows {
			t.Run(string(tb.platform)+" "+r.name, func(t *testing.T) {
				env := map[string]string{}
				for _, m := range []map[string]string{tb.base, r.env} {
					for k, v := range m {
						env[k] = v
					}
				}
				c, ok, err := Detect(func(k string) string { return env[k] })
				require.NoError(t, err)
				require.True(t, ok)
				assert.Equal(t, tb.platform, c.Platform)
				assert.Equal(t, r.runURL, c.RunURL)
				assert.Equal(t, r.ref, c.Ref)
				assert.Equal(t, tb.repoURL, c.RepositoryURL)
				if r.pr == 0 {
					assert.Nil(t, c.Change)
				} else {
					require.NotNil(t, c.Change)
					assert.Equal(t, r.pr, c.Change.Number)
				}
			})
		}
	}
}
