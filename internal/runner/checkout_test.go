package runner

import (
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
// scan of a branch on the default version of the project.
func TestReadCheckout(t *testing.T) {
	githubTag := map[string]string{
		"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "acme/app", "GITHUB_SERVER_URL": "https://github.com",
		"GITHUB_RUN_ID": "99", "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/tags/v1.2.0",
	}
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
		{name: "a branch wins over the ref of the CI run", env: githubTag, onBranch: true, wantCI: githubRun},
		{name: "a detached HEAD in a CI run takes the ref of the run", detached: true, env: githubTag, wantRef: "refs/tags/v1.2.0", wantCI: githubRun},
		{name: "a detached HEAD outside CI has no ref", detached: true},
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
			assert.Equal(t, "https://github.com/acme/app", got.head.Origin, "the origin holds no token")
			assert.Equal(t, tc.wantPath, got.head.RepoPath)
			assert.Equal(t, tc.wantCI, got.ci)
		})
	}
}

// TestReadCheckoutOutsideAWorkingTree holds that a target with no git
// working tree, such as an endpoint audit, still records the CI run.
func TestReadCheckoutOutsideAWorkingTree(t *testing.T) {
	env := map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "acme/app", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_RUN_ID": "99"}
	for _, target := range []string{"", t.TempDir()} {
		got := readCheckout(target, func(k string) string { return env[k] })
		assert.Equal(t, checkout{ci: &report.CIRun{Platform: "github", RunURL: "https://github.com/acme/app/actions/runs/99"}}, got, target)
	}
}
