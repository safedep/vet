// Package ci reads the CI platform that runs vet, and the change that it
// builds. The adapters that write to a platform, such as the pull request
// comment, live in a package for each platform under internal/ci.
package ci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Platform names a CI platform.
type Platform string

// The CI platforms that vet knows.
const (
	PlatformGitHub    Platform = "github"
	PlatformGitLab    Platform = "gitlab"
	PlatformJenkins   Platform = "jenkins"
	PlatformAzure     Platform = "azure"
	PlatformBuildkite Platform = "buildkite"
)

// Context is the CI run that runs vet.
type Context struct {
	Platform Platform
	// Repository is owner/name, on GitHub only.
	Repository string
	ServerURL  string
	APIURL     string
	// RepositoryURL is the URL of the repository of the run, or "" when
	// the platform does not give it.
	RepositoryURL string
	// RunID is the id of the workflow run. RunURL is the page of the run,
	// with its logs and its summary.
	RunID  string
	RunURL string
	// Workspace is the directory of the checkout.
	Workspace string
	// Output is the file of the step outputs, or "".
	Output string
	// Ref is the branch or the tag of the run, as refs/heads/main or
	// refs/tags/v1.2.0, or "". A pull request run has no ref, because the
	// ref of pull_request_target names the base branch.
	Ref string
	// Change is the pull request of the run, or nil for a push or a
	// schedule.
	Change *Change
}

// SetOutput appends name=value to the file of the step outputs. It does
// nothing when the run has no such file.
func (c Context) SetOutput(name, value string) (err error) {
	if c.Output == "" {
		return nil
	}
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("the step output %s holds a line break", name)
	}
	f, err := os.OpenFile(c.Output, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("write the step output: %w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	_, err = fmt.Fprintf(f, "%s=%s\n", name, value)
	return err
}

// Change is a pull request.
type Change struct {
	Number  int
	BaseSHA string
	HeadSHA string
	// HeadRepository is owner/name of the repository of the head branch.
	HeadRepository string
	// Fork is true when the head branch is in another repository. The
	// token of a fork run cannot write to the base repository.
	Fork bool
	// Private is true for a private base repository.
	Private bool
}

// AnnotationLevel is how the platform marks an annotation.
type AnnotationLevel string

const (
	AnnotationError   AnnotationLevel = "error"
	AnnotationWarning AnnotationLevel = "warning"
)

// Annotation is a message at a line of a file, as the platform shows it in
// the diff of the change.
type Annotation struct {
	Level AnnotationLevel
	Path  string
	Line  int
	Title string
	Text  string
}

// ErrNoWriteAccess means that the token of the run cannot write a comment,
// for example the read-only token of a fork run.
var ErrNoWriteAccess = errors.New("the CI token cannot write a comment")

// Comment is a comment on a change.
type Comment struct {
	ID   string
	Body string
	URL  string
}

// Commenter finds and writes the one comment of vet on a change.
type Commenter interface {
	// Find returns the comment that holds marker, or nil.
	Find(ctx context.Context, marker string) (*Comment, error)
	// Upsert creates the comment when old is nil, else it edits old. It
	// returns the URL of the comment.
	Upsert(ctx context.Context, old *Comment, body string) (string, error)
}

// Detect reads the CI context from the environment. It is false when vet
// does not run on a CI platform that it knows. An error means a known
// platform with an event that vet cannot read.
func Detect(getenv func(string) string) (Context, bool, error) {
	if getenv("GITHUB_ACTIONS") == "true" {
		c, err := detectGitHub(getenv)
		return c, true, err
	}
	for _, p := range platforms {
		if getenv(p.marker) != "" {
			return p.context(getenv), true, nil
		}
	}
	return Context{}, false, nil
}

// platformEnv holds the variables that a CI platform documents for a run.
// Each variable is the name of an environment variable.
type platformEnv struct {
	platform Platform
	// marker is set on each run of the platform.
	marker string
	// runURL returns the page of the run.
	runURL func(getenv func(string) string) string
	// repository is the URL of the repository of the run.
	repository string
	// branch and tag are names. ref is a full ref, as refs/heads/main,
	// for a platform that gives one.
	branch, tag, ref string
	// pullRequests hold the number of the pull request. The first one
	// that is set wins.
	pullRequests []string
}

// platforms are the CI platforms other than GitHub Actions. Bitbucket
// Pipelines and CircleCI are not in the list yet.
var platforms = []platformEnv{
	{
		platform: PlatformGitLab, marker: "GITLAB_CI", runURL: variable("CI_PIPELINE_URL"), repository: "CI_PROJECT_URL",
		branch: "CI_COMMIT_BRANCH", tag: "CI_COMMIT_TAG", pullRequests: []string{"CI_MERGE_REQUEST_IID"},
	},
	{
		// BRANCH_NAME, TAG_NAME and CHANGE_ID are the variables of a
		// multibranch pipeline. GIT_URL is the variable of the Git plugin.
		platform: PlatformJenkins, marker: "JENKINS_URL", runURL: variable("BUILD_URL"), repository: "GIT_URL",
		branch: "BRANCH_NAME", tag: "TAG_NAME", pullRequests: []string{"CHANGE_ID"},
	},
	{
		// A pull request of a GitHub repository has a number that is not
		// its id.
		platform: PlatformAzure, marker: "TF_BUILD", runURL: azureRunURL, repository: "BUILD_REPOSITORY_URI",
		ref: "BUILD_SOURCEBRANCH", pullRequests: []string{"SYSTEM_PULLREQUEST_PULLREQUESTNUMBER", "SYSTEM_PULLREQUEST_PULLREQUESTID"},
	},
	{
		// BUILDKITE_PULL_REQUEST is "false" outside a pull request.
		platform: PlatformBuildkite, marker: "BUILDKITE", runURL: variable("BUILDKITE_BUILD_URL"), repository: "BUILDKITE_REPO",
		branch: "BUILDKITE_BRANCH", tag: "BUILDKITE_TAG", pullRequests: []string{"BUILDKITE_PULL_REQUEST"},
	},
}

func variable(name string) func(func(string) string) string {
	return func(getenv func(string) string) string { return getenv(name) }
}

// azureRunURL is the results page of the build.
func azureRunURL(getenv func(string) string) string {
	collection, project, id := getenv("SYSTEM_COLLECTIONURI"), getenv("SYSTEM_TEAMPROJECT"), getenv("BUILD_BUILDID")
	if collection == "" || project == "" || id == "" {
		return ""
	}
	return strings.TrimRight(collection, "/") + "/" + url.PathEscape(project) + "/_build/results?buildId=" + url.QueryEscape(id)
}

// context reads the run of the platform. A pull request run has no ref,
// as on GitHub, because its branch is not the version of the scan.
func (p platformEnv) context(getenv func(string) string) Context {
	c := Context{Platform: p.platform, RunURL: p.runURL(getenv), RepositoryURL: getenv(p.repository)}
	for _, name := range p.pullRequests {
		v := getenv(name)
		if v == "" || v == "false" {
			continue
		}
		// A set value marks a pull request run, also when its id is not a
		// number, so the run takes no ref.
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.Change = &Change{Number: n}
		}
		return c
	}
	switch {
	case p.ref != "":
		if ref := getenv(p.ref); strings.HasPrefix(ref, "refs/heads/") || strings.HasPrefix(ref, "refs/tags/") {
			c.Ref = ref
		}
	case p.tag != "" && getenv(p.tag) != "":
		c.Ref = "refs/tags/" + getenv(p.tag)
	case p.branch != "" && getenv(p.branch) != "":
		c.Ref = "refs/heads/" + getenv(p.branch)
	}
	return c
}

func detectGitHub(getenv func(string) string) (Context, error) {
	c := Context{
		Platform:   PlatformGitHub,
		Repository: getenv("GITHUB_REPOSITORY"),
		ServerURL:  strings.TrimRight(getenv("GITHUB_SERVER_URL"), "/"),
		APIURL:     strings.TrimRight(getenv("GITHUB_API_URL"), "/"),
		Workspace:  getenv("GITHUB_WORKSPACE"),
		Output:     getenv("GITHUB_OUTPUT"),
	}
	if c.ServerURL != "" && c.Repository != "" {
		c.RepositoryURL = c.ServerURL + "/" + c.Repository
	}
	pullRequest := strings.HasPrefix(getenv("GITHUB_EVENT_NAME"), "pull_request")
	if ref := getenv("GITHUB_REF"); !pullRequest && (strings.HasPrefix(ref, "refs/heads/") || strings.HasPrefix(ref, "refs/tags/")) {
		c.Ref = ref
	}
	c.RunID = getenv("GITHUB_RUN_ID")
	if c.RunID != "" && c.ServerURL != "" && c.Repository != "" {
		c.RunURL = c.ServerURL + "/" + c.Repository + "/actions/runs/" + c.RunID
	}
	path := getenv("GITHUB_EVENT_PATH")
	if path == "" || !pullRequest {
		return c, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return c, fmt.Errorf("read the GitHub event: %w", err)
	}
	var ev githubEvent
	if err := json.Unmarshal(data, &ev); err != nil {
		return c, fmt.Errorf("read the GitHub event %s: %w", path, err)
	}
	pr := ev.PullRequest
	if pr == nil || pr.Number == 0 {
		return c, nil
	}
	c.Change = &Change{
		Number:  pr.Number,
		BaseSHA: pr.Base.SHA,
		HeadSHA: pr.Head.SHA,
		Private: ev.Repository.Private,
		// A fork whose repository is gone has no head repository.
		Fork: pr.Head.Repo == nil || pr.Head.Repo.FullName != ev.Repository.FullName,
	}
	if pr.Head.Repo != nil {
		c.Change.HeadRepository = pr.Head.Repo.FullName
	}
	return c, nil
}

type githubEvent struct {
	PullRequest *struct {
		Number int `json:"number"`
		Base   struct {
			SHA string `json:"sha"`
		} `json:"base"`
		Head struct {
			SHA  string `json:"sha"`
			Repo *struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"head"`
	} `json:"pull_request"`
	Repository struct {
		FullName string `json:"full_name"`
		Private  bool   `json:"private"`
	} `json:"repository"`
}
