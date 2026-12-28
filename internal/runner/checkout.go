package runner

import (
	"errors"
	"os"
	"strings"

	"github.com/safedep/dry/log"

	"github.com/safedep/vet/v2/internal/ci"
	"github.com/safedep/vet/v2/internal/gitbase"
	"github.com/safedep/vet/v2/internal/plugins/sources/git"
	"github.com/safedep/vet/v2/report"
)

// checkout is the git working tree of a scan target and the CI run of the
// scan. SafeDep Cloud places a scan in a project and a version by them.
type checkout struct {
	head gitbase.Head
	// origin is the origin of head in the form of git.OriginURL, with no
	// token.
	origin string
	ci     *report.CIRun
}

// readCheckout reads the CI run of the scan and, for a directory target,
// its git working tree. A failure does not stop the scan, because the
// fields only place the scan in SafeDep Cloud.
func readCheckout(target string, getenv func(string) string) checkout {
	run, onCI, err := ci.Detect(getenv)
	if err != nil {
		log.Warnf("vet could not read the event of the CI run: %v", err)
	}
	var c checkout
	if onCI {
		// The run URL comes from a CI variable, such as BUILD_URL of
		// Jenkins, and can hold a user and a token. The report, the scan
		// file and the cloud report hold it.
		c.ci = &report.CIRun{Platform: string(run.Platform), RunURL: git.Redact(run.RunURL)}
		if run.Change != nil {
			c.ci.PullRequest = run.Change.Number
		}
	}
	if info, err := os.Stat(target); err != nil || !info.IsDir() {
		return c
	}
	head, err := gitbase.ReadHead(target)
	switch {
	case errors.Is(err, gitbase.ErrNotRepository):
		return c
	case err != nil:
		log.Warnf("vet could not read the git working tree of %s: %v", target, err)
		return c
	}
	// A CI checkout often has a detached HEAD. The ref of a push or a tag
	// run then names the branch or the tag. A pull request run has no ref,
	// so SafeDep Cloud uses its number. The ref names a branch of the
	// repository of the run, and a job can check out another one. A run
	// that does not give its repository gives no ref.
	if head.Ref == "" && sameRepository(head.Origin, run.RepositoryURL) {
		head.Ref = run.Ref
	}
	c.head, c.origin = head, git.OriginURL(head.Origin)
	return c
}

// sameRepository reports whether two URLs name one repository: the same
// host and path, whatever the scheme, the user and the ".git" suffix. A
// forge path matches in any case. A local path matches only in the same
// case, because a disk on Linux can hold /srv/Team and /srv/team.
func sameRepository(a, b string) bool {
	ka, errA := git.Key(a)
	kb, errB := git.Key(b)
	if errA != nil || errB != nil {
		return false
	}
	_, localA := git.LocalPath(a)
	_, localB := git.LocalPath(b)
	if localA || localB {
		return ka == kb
	}
	return strings.EqualFold(ka, kb)
}
