package runner

import (
	"os"
	"path/filepath"
	"testing"

	gogit "github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/gitbase/gitbasetest"
	"github.com/safedep/vet/v2/report"
)

// TestReadCheckout holds the git fields and the CI run that SafeDep Cloud
// uses to place a scan in a project and a version. A wrong ref puts the
// scan of a branch or of a pull request on the version of another branch.
func TestReadCheckout(t *testing.T) {
	github := map[string]string{
		"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "acme/app", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_RUN_ID": "99",
	}
	with := func(extra map[string]string) map[string]string {
		env := map[string]string{}
		for _, m := range []map[string]string{github, extra} {
			for k, v := range m {
				env[k] = v
			}
		}
		return env
	}
	event := filepath.Join(t.TempDir(), "event.json")
	require.NoError(t, os.WriteFile(event, []byte(`{"pull_request": {"number": 7, "base": {"sha": "1111111111111111111111111111111111111111"},
		"head": {"sha": "2222222222222222222222222222222222222222", "repo": {"full_name": "acme/app"}}}, "repository": {"full_name": "acme/app"}}`), 0o600))
	tag := with(map[string]string{"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/tags/v1.2.0"})
	pullRequestTarget := with(map[string]string{"GITHUB_EVENT_NAME": "pull_request_target", "GITHUB_EVENT_PATH": event, "GITHUB_REF": "refs/heads/main"})
	githubRun := &report.CIRun{Platform: "github", RunURL: "https://github.com/acme/app/actions/runs/99"}
	cases := []struct {
		name     string
		dir      string
		detached bool
		env      map[string]string
		// onBranch wants the branch of the repository as the ref.
		onBranch bool
		wantRef  string
		wantPath string
		wantCI   *report.CIRun
	}{
		{name: "the root on a branch", onBranch: true},
		{name: "a directory of the repository", dir: filepath.Join("apps", "web"), onBranch: true, wantPath: "apps/web"},
		{name: "a branch wins over the ref of the CI run", env: tag, onBranch: true, wantCI: githubRun},
		{name: "a detached HEAD in a CI run takes the ref of the run", detached: true, env: tag, wantRef: "refs/tags/v1.2.0", wantCI: githubRun},
		{
			name: "a detached HEAD of a pull request keeps no ref, because the ref of the run is the base branch", detached: true,
			env: pullRequestTarget, wantCI: &report.CIRun{Platform: "github", RunURL: githubRun.RunURL, PullRequest: 7},
		},
		{
			name: "a detached HEAD of a pull request whose event vet cannot read keeps no ref", detached: true,
			env: with(map[string]string{"GITHUB_EVENT_NAME": "pull_request_target", "GITHUB_REF": "refs/heads/main"}), wantCI: githubRun,
		},
		{
			name: "a detached HEAD of another repository than the run's keeps no ref", detached: true,
			env:    with(map[string]string{"GITHUB_REPOSITORY": "other/lib", "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/tags/v1.2.0"}),
			wantCI: &report.CIRun{Platform: "github", RunURL: "https://github.com/other/lib/actions/runs/99"},
		},
		{name: "a detached HEAD outside CI has no ref", detached: true},
		{
			name: "a detached HEAD in a Buildkite run of the repository takes the ref of the run", detached: true,
			env: map[string]string{
				"BUILDKITE": "true", "BUILDKITE_BUILD_URL": "https://buildkite.com/acme/app/builds/9",
				"BUILDKITE_REPO": "git@github.com:acme/app.git", "BUILDKITE_BRANCH": "main", "BUILDKITE_PULL_REQUEST": "false",
			},
			wantRef: "refs/heads/main", wantCI: &report.CIRun{Platform: "buildkite", RunURL: "https://buildkite.com/acme/app/builds/9"},
		},
		{
			name: "a detached HEAD in a GitLab run of another repository keeps no ref", detached: true,
			env: map[string]string{
				"GITLAB_CI": "true", "CI_PIPELINE_URL": "https://gitlab.com/other/lib/-/pipelines/7",
				"CI_PROJECT_URL": "https://gitlab.com/other/lib", "CI_COMMIT_TAG": "v1.2.0",
			},
			wantCI: &report.CIRun{Platform: "gitlab", RunURL: "https://gitlab.com/other/lib/-/pipelines/7"},
		},
		{
			name: "the run URL holds no token", env: map[string]string{
				"JENKINS_URL": "https://ci.example.com/", "BUILD_URL": "https://admin:secret@ci.example.com/job/app/5/", // trufflehog:ignore
			},
			onBranch: true, wantCI: &report.CIRun{Platform: "jenkins", RunURL: "https://ci.example.com/job/app/5/"},
		},
		{
			name: "a detached HEAD in a Jenkins run that names no repository keeps no ref", detached: true,
			env:    map[string]string{"JENKINS_URL": "https://ci.example.com/", "BUILD_URL": "https://ci.example.com/job/app/5/", "BRANCH_NAME": "main"},
			wantCI: &report.CIRun{Platform: "jenkins", RunURL: "https://ci.example.com/job/app/5/"},
		},
		{
			name: "a detached HEAD of a GitLab merge request keeps no ref", detached: true,
			env: map[string]string{
				"GITLAB_CI": "true", "CI_PIPELINE_URL": "https://github.com/acme/app/-/pipelines/8",
				"CI_PROJECT_URL": "https://github.com/acme/app", "CI_MERGE_REQUEST_IID": "12", "CI_COMMIT_BRANCH": "feature",
			},
			wantCI: &report.CIRun{Platform: "gitlab", RunURL: "https://github.com/acme/app/-/pipelines/8", PullRequest: 12},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := gitbasetest.Repo(t, map[string]string{"apps/web/package.json": "{}"})
			repo, err := gogit.PlainOpen(root)
			require.NoError(t, err)
			_, err = repo.CreateRemote(&gitconfig.RemoteConfig{Name: "origin", URLs: []string{"https://x-access-token:secret@github.com/acme/app.git"}}) // trufflehog:ignore
			require.NoError(t, err)
			head, err := repo.Head()
			require.NoError(t, err)
			if tc.detached {
				wt, err := repo.Worktree()
				require.NoError(t, err)
				require.NoError(t, wt.Checkout(&gogit.CheckoutOptions{Hash: head.Hash()}))
			}

			got := readCheckout(filepath.Join(root, tc.dir), func(k string) string { return tc.env[k] })

			wantRef := tc.wantRef
			if tc.onBranch {
				wantRef = head.Name().String()
			}
			assert.Equal(t, wantRef, got.head.Ref)
			assert.Equal(t, head.Hash().String(), got.head.SHA)
			assert.Equal(t, "https://github.com/acme/app", got.origin, "the origin holds no token")
			assert.Equal(t, tc.wantPath, got.head.RepoPath)
			assert.Equal(t, tc.wantCI, got.ci)
		})
	}
}

// TestReadCheckoutOutsideAWorkingTree holds that a directory with no git
// working tree still records the CI run.
func TestReadCheckoutOutsideAWorkingTree(t *testing.T) {
	env := map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "acme/app", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_RUN_ID": "99"}
	got := readCheckout(t.TempDir(), func(k string) string { return env[k] })
	assert.Equal(t, checkout{ci: &report.CIRun{Platform: "github", RunURL: "https://github.com/acme/app/actions/runs/99"}}, got)
}

// TestSameRepository holds the check that gives a detached HEAD the ref of
// the CI run. A wrong match puts the scan of one repository on a version of
// another.
func TestSameRepository(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"https://github.com/acme/app", "git@github.com:acme/app.git", true},
		{"https://GitHub.com/Acme/App.git", "https://github.com/acme/app", true},
		{"https://gitlab.com/group/sub/app.git", "git@gitlab.com:group/sub/app.git", true},
		{"https://acme@dev.azure.com/acme/Web%20App/_git/app", "https://dev.azure.com/acme/Web%20App/_git/app", true},
		{"https://github.com/acme/app", "https://github.com/acme/web", false},
		{"https://gitlab.com/group/sub/app", "https://gitlab.com/group/app", false},
		{"https://github.com/acme/app", "https://gitlab.com/acme/app", false},
		{"https://github.com/acme/app", "", false},
		{"file:///srv/team/app.git", "file:///srv/team/app", true},
		{"file:///srv/Team/app.git", "file:///srv/team/app.git", false},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, sameRepository(tc.a, tc.b), "%s and %s", tc.a, tc.b)
	}
}
