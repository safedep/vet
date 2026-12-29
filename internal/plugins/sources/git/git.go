// Package git is the source of a git repository: vet clones it into a
// temporary directory and scans the clone.
package git

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/safedep/dry/log"

	"github.com/safedep/vet/v2/internal/github"
	"github.com/safedep/vet/v2/plugin"
)

// Name is the registered name of the source.
const Name = "git"

// Options configure the source.
type Options struct {
	// Target is the repository URL. A "#ref" suffix names the branch or
	// tag to clone.
	Target string `json:"target"`
	// Tokens gives the token for GitHub. Nil means no token.
	Tokens github.TokenProvider `json:"-"`
}

// Source yields the clone of one repository.
type Source struct {
	opts Options
}

// New returns the source.
func New(o Options) *Source { return &Source{opts: o} }

// Artifacts clones the repository with depth 1 and yields the clone. The
// key is "git:" and the host and path of the URL, without ".git".
func (s *Source) Artifacts(ctx context.Context) iter.Seq2[plugin.Artifact, error] {
	return func(yield func(plugin.Artifact, error) bool) {
		repoURL, ref := splitRef(s.opts.Target)
		key, err := Key(repoURL)
		if err != nil {
			yield(plugin.Artifact{}, err)
			return
		}
		dir, err := os.MkdirTemp("", "vet-git-")
		if err != nil {
			yield(plugin.Artifact{}, err)
			return
		}
		cleanup := func() error { return os.RemoveAll(dir) }

		auth, err := s.auth(ctx, repoURL)
		if err != nil {
			yield(plugin.Artifact{}, errors.Join(err, cleanup()))
			return
		}
		cloneURL := repoURL
		if p, ok := LocalPath(repoURL); ok {
			cloneURL = p
		}
		co := &gogit.CloneOptions{URL: cloneURL, Depth: 1, Auth: auth, SingleBranch: true, Tags: gogit.NoTags}
		if ref != "" {
			co.ReferenceName = plumbing.ReferenceName(ref)
		}
		err = clone(ctx, dir, co, ref)
		if co.Auth != nil && rejected(err) {
			// A token that GitHub rejects, such as an expired one, must not
			// stop the clone of a public repository.
			log.Warnf("git: GitHub rejected the token for %s, the clone tries again with no token", Redact(repoURL))
			co.Auth = nil
			if rmErr := removeContents(dir); rmErr != nil {
				err = errors.Join(err, rmErr)
			} else if anonErr := clone(ctx, dir, co, ref); anonErr != nil {
				err = errors.Join(err, anonErr)
			} else {
				err = nil
			}
		}
		if err != nil {
			yield(plugin.Artifact{}, errors.Join(fmt.Errorf("clone %s: %w", Redact(repoURL), err), cleanup()))
			return
		}
		yield(plugin.Artifact{
			Kind:  plugin.ArtifactDirectory,
			Root:  os.DirFS(dir),
			Path:  dir,
			Label: Redact(s.opts.Target),
			Key:   key,
			Close: cleanup,
		}, nil)
	}
}

// clone tries the ref as a branch, then as a tag.
func clone(ctx context.Context, dir string, co *gogit.CloneOptions, ref string) error {
	if ref == "" || strings.HasPrefix(ref, "refs/") {
		_, err := gogit.PlainCloneContext(ctx, dir, false, co)
		return err
	}
	var errs []error
	for _, name := range []plumbing.ReferenceName{plumbing.NewBranchReferenceName(ref), plumbing.NewTagReferenceName(ref)} {
		co.ReferenceName = name
		_, err := gogit.PlainCloneContext(ctx, dir, false, co)
		if err == nil {
			return nil
		}
		errs = append(errs, err)
		if rmErr := removeContents(dir); rmErr != nil {
			return errors.Join(append(errs, rmErr)...)
		}
	}
	return errors.Join(errs...)
}

// rejected reports a clone error that says that the server rejected the
// credentials.
func rejected(err error) bool {
	return errors.Is(err, transport.ErrAuthenticationRequired) || errors.Is(err, transport.ErrAuthorizationFailed)
}

func removeContents(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(dir + string(os.PathSeparator) + e.Name()); err != nil {
			return err
		}
	}
	return nil
}

// auth returns the token of the provider for a github.com HTTPS URL, and
// nil for any other URL or when there is no token.
func (s *Source) auth(ctx context.Context, repoURL string) (transport.AuthMethod, error) {
	if s.opts.Tokens == nil {
		return nil, nil
	}
	u, err := url.Parse(repoURL)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") {
		return nil, nil
	}
	token, err := s.opts.Tokens.Token(ctx)
	if errors.Is(err, github.ErrNoToken) {
		log.Debugf("git: no GitHub token, the clone of %s is anonymous", Redact(repoURL))
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &http.BasicAuth{Username: "x-access-token", Password: token}, nil
}

func splitRef(target string) (string, string) {
	repo, ref, _ := strings.Cut(target, "#")
	return repo, ref
}

// Key returns the target key of a repository URL, for example
// "git:github.com/safedep/vet".
func Key(repoURL string) (string, error) {
	if rest, ok := strings.CutPrefix(repoURL, "git@"); ok {
		host, path, found := strings.Cut(rest, ":")
		if !found {
			return "", fmt.Errorf("bad repository URL %q", Redact(repoURL))
		}
		return "git:" + strings.ToLower(host) + "/" + trimGit(path), nil
	}
	if p, ok := LocalPath(repoURL); ok {
		return "git:file:" + trimGit(filepath.ToSlash(filepath.Clean(p))), nil
	}
	u, err := url.Parse(repoURL)
	if err != nil {
		return "", fmt.Errorf("bad repository URL %q", Redact(repoURL))
	}
	if u.Host == "" {
		return "", fmt.Errorf("bad repository URL %q", Redact(repoURL))
	}
	return "git:" + strings.ToLower(u.Host) + "/" + trimGit(strings.TrimPrefix(u.Path, "/")), nil
}

// Redact removes the user name and the password from a repository URL, as
// in https://x-access-token:$TOKEN@github.com/org/repo. The report, the
// state index and the messages hold the target, and a CI job keeps them as
// artifacts.
func Redact(target string) string {
	var prefix, rest string
	if r, ok := strings.CutPrefix(target, "//"); ok {
		// A lockfile can record a protocol-relative URL, as in
		// //user:token@registry.example.com/pkg.tgz. Its query can hold
		// another URL, so this check comes before the cut at "://".
		prefix, rest = "//", r
	} else if scheme, r, ok := strings.Cut(target, "://"); ok {
		prefix, rest = scheme+"://", r
	} else {
		return target
	}
	authority, path, _ := strings.Cut(rest, "/")
	if at := strings.LastIndex(authority, "@"); at >= 0 && !sshUser(target, authority[:at]) {
		authority = authority[at+1:]
	}
	if path == "" && !strings.Contains(rest, "/") {
		return prefix + authority
	}
	// The path or the query can hold another URL with its own token, as
	// in https://proxy.example/a?source=https://user:$TOKEN@host/b.
	return prefix + authority + "/" + RedactText(path)
}

// OriginURL returns a repository URL as https://<host>/<owner>/<repo>, the
// form by which SafeDep Cloud finds the project of a scan. It takes the
// HTTPS, SSH and scp forms, and drops the user name, the token, the port and
// ".git". It returns "" for a URL whose path is not exactly an owner and a
// repository, such as a GitLab subgroup, and for a local repository.
func OriginURL(repoURL string) string {
	var host, path string
	if strings.Contains(repoURL, "://") {
		u, err := url.Parse(repoURL)
		if err != nil || u.Scheme == "file" {
			return ""
		}
		// The escaped path keeps a reserved character, such as %23, in the
		// name of the repository.
		host, path = u.Hostname(), u.EscapedPath()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	} else {
		// The scp form, [user@]host:owner/repo. As in git, a slash before
		// the colon makes a local path. A one-letter host is the drive of a
		// Windows path, as in C:/repos/app. A path with "@" or ":" is not
		// this form, and can hold a token.
		authority, p, ok := strings.Cut(repoURL, ":")
		host, path = authority[strings.LastIndex(authority, "@")+1:], p
		if !ok || len(host) == 1 || strings.ContainsAny(authority, `/\`) || strings.ContainsAny(path, "@:") {
			return ""
		}
	}
	parts := strings.Split(trimGit(strings.Trim(path, "/")), "/")
	if host == "" || len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return "https://" + strings.ToLower(host) + "/" + parts[0] + "/" + parts[1]
}

// sshUser reports a user with no password on an ssh URL, as the git user
// of git+ssh://git@github.com/a/b.git. npm writes that form for each git
// dependency. It is not a secret, and a finding id hashes it.
func sshUser(url, userinfo string) bool {
	lower := strings.ToLower(url)
	return (strings.HasPrefix(lower, "ssh://") || strings.HasPrefix(lower, "git+ssh://")) && !strings.Contains(userinfo, ":")
}

// urlInText matches a URL in a line of text. It ends at a space, a single
// or double quote, "<", ">" or a backtick.
var urlInText = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>` + "`" + `]+`)

// RedactText removes the user name and the password from each URL in a
// text, such as a line of requirements.txt that a finding shows.
// Known uncovered cases: a password with a quote, "<", ">", a backtick or
// "/", a comma between two URLs, "?" or "#" with "@" and no path, and a URL
// that JSON escapes.
func RedactText(s string) string { return urlInText.ReplaceAllStringFunc(s, Redact) }

// LocalPath returns the path of a file:// URL. It takes a Windows path in
// both forms, file://C:\repo and file:///C:/repo, which url.Parse rejects.
func LocalPath(repoURL string) (string, bool) {
	p, ok := strings.CutPrefix(repoURL, "file://")
	if !ok {
		return "", false
	}
	if len(p) > 2 && p[0] == '/' && p[2] == ':' {
		p = p[1:]
	}
	return filepath.FromSlash(p), true
}

func trimGit(p string) string {
	return strings.TrimSuffix(strings.TrimSuffix(p, "/"), ".git")
}
