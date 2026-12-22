package runner

import (
	"errors"
	"os"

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
		c.ci = &report.CIRun{Platform: string(run.Platform), RunURL: run.RunURL}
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
	// run then names the branch or the tag. The ref of a pull request run
	// can name the base branch, as with pull_request_target, so a pull
	// request scan keeps no ref and SafeDep Cloud uses its number.
	if head.Ref == "" && run.Change == nil {
		head.Ref = run.Ref
	}
	c.head, c.origin = head, git.OriginURL(head.Origin)
	return c
}
