package gitbase

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/gitbase/gitbasetest"
)

func TestOpenAndWalk(t *testing.T) {
	dir := gitbasetest.Repo(t, map[string]string{"app/main.py": "import os\n", "app/lib/util.py": "x = 1\n", "README.md": "x\n"})

	tree, err := Open(filepath.Join(dir, "app"), "HEAD")
	require.NoError(t, err)
	assert.False(t, tree.Commit.IsZero())

	t.Chdir(filepath.Join(dir, "app"))
	_, err = Open(".", "HEAD")
	require.NoError(t, err, "a relative directory works")

	var files []string
	require.NoError(t, tree.Walk(context.Background(), func(rel string, _ *object.File) error {
		files = append(files, rel)
		return nil
	}))
	assert.ElementsMatch(t, []string{"main.py", "lib/util.py"}, files, "paths are relative to the directory")
}

func TestOpenErrors(t *testing.T) {
	_, err := Open(t.TempDir(), "HEAD")
	assert.ErrorIs(t, err, ErrNotRepository)

	dir := gitbasetest.Repo(t, map[string]string{"a.txt": "a"})
	_, err = Open(dir, "no-such-branch")
	assert.ErrorIs(t, err, ErrRevision)
}

func TestWriteBlob(t *testing.T) {
	dir := gitbasetest.Repo(t, map[string]string{"a/b.txt": "base"})
	tree, err := Open(dir, "HEAD")
	require.NoError(t, err)
	out := t.TempDir()
	require.NoError(t, tree.Walk(context.Background(), func(rel string, f *object.File) error {
		return WriteBlob(f, filepath.Join(out, filepath.FromSlash(rel)))
	}))
	same, err := SameBlob(fstest.MapFS{"b.txt": {Data: []byte("base")}}, "b.txt", plumbing.ComputeHash(plumbing.BlobObject, []byte("base")))
	require.NoError(t, err)
	assert.True(t, same)
	assert.FileExists(t, filepath.Join(out, "a", "b.txt"))
}

func TestSameBlobIgnoresCRLF(t *testing.T) {
	lf := []byte("on: push\njobs: {}\n")
	base := plumbing.ComputeHash(plumbing.BlobObject, lf)
	cases := []struct {
		name string
		data string
		want bool
	}{
		{name: "same bytes", data: string(lf), want: true},
		{name: "CRLF checkout of the LF blob", data: "on: push\r\njobs: {}\r\n", want: true},
		{name: "changed", data: "on: pull_request\njobs: {}\n"},
		{name: "changed with CRLF", data: "on: pull_request\r\njobs: {}\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SameBlob(fstest.MapFS{"ci.yml": {Data: []byte(tc.data)}}, "ci.yml", base)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestSameBlobAcrossReads hashes a file larger than one read of io.Copy,
// with a CRLF pair across the end of a read.
func TestSameBlobAcrossReads(t *testing.T) {
	lf := []byte(strings.Repeat("a", 32<<10-1) + "\n" + strings.Repeat("b\n", 40<<10))
	crlf := bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n"))
	base := plumbing.ComputeHash(plumbing.BlobObject, lf)
	for name, data := range map[string][]byte{"lf": lf, "crlf": crlf, "changed": append(slices.Clone(crlf), 'x')} {
		got, err := SameBlob(fstest.MapFS{"m.bin": {Data: data}}, "m.bin", base)
		require.NoError(t, err)
		assert.Equal(t, name != "changed", got, name)
	}
}

func TestLocalPath(t *testing.T) {
	cases := map[string]bool{
		"go.mod":          true,
		"src/app/main.go": true,
		"../etc/passwd":   false,
		"src/../../x":     false,
		"/etc/passwd":     false,
		"":                false,
		"src/./main.go":   false,
	}
	for rel, want := range cases {
		assert.Equal(t, want, localPath(rel), rel)
	}
}

func TestFS(t *testing.T) {
	dir := gitbasetest.Repo(t, map[string]string{"app/policy.yml": "version: 2\n", "app/lib/util.py": "x = 1\n", "README.md": "x\n"})
	gitbasetest.Write(t, dir, "app/policy.yml", "head\n")

	tree, err := Open(filepath.Join(dir, "app"), "HEAD")
	require.NoError(t, err)
	require.NoError(t, fstest.TestFS(tree.FS(), "policy.yml", "lib/util.py"))

	data, err := fs.ReadFile(tree.FS(), "policy.yml")
	require.NoError(t, err)
	assert.Equal(t, "version: 2\n", string(data), "the FS reads the base, not the head")

	_, err = fs.Stat(tree.FS(), "README.md")
	assert.ErrorIs(t, err, fs.ErrNotExist, "the FS holds only the directory")
}

func TestRepoPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symbolic links")
	}
	repo := gitbasetest.Repo(t, map[string]string{"a/p.yml": "x", "elsewhere/p.yml": "y"})
	tree, err := Open(repo, "HEAD")
	require.NoError(t, err)

	rel, ok, err := tree.RepoPath(filepath.Join(repo, "a", "p.yml"))
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "a/p.yml", rel)

	rel, ok, err = tree.RepoPath(filepath.Join(repo, "gone", "deep", "p.yml"))
	require.NoError(t, err)
	assert.True(t, ok, "a path that the working tree does not have")
	assert.Equal(t, "gone/deep/p.yml", rel)

	_, ok, err = tree.RepoPath(filepath.Join(t.TempDir(), "p.yml"))
	require.NoError(t, err)
	assert.False(t, ok, "a path outside the working tree")

	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(repo, link))
	rel, ok, err = tree.RepoPath(filepath.Join(link, "a", "p.yml"))
	require.NoError(t, err)
	assert.True(t, ok, "a link above the working tree resolves")
	assert.Equal(t, "a/p.yml", rel)

	require.NoError(t, os.Symlink("elsewhere", filepath.Join(repo, "b")))
	_, _, err = tree.RepoPath(filepath.Join(repo, "b", "p.yml"))
	assert.ErrorIs(t, err, ErrLink, "a link in the working tree")
}

// TestReadHeadOfALinkedWorkingTree holds the ref, the commit and the
// origin of a working tree of git worktree add. Its .git is a file, and
// the refs and the config are in the main working tree.
func TestReadHeadOfALinkedWorkingTree(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("needs git")
	}
	repo := gitbasetest.Repo(t, map[string]string{"a.txt": "a"})
	linked := filepath.Join(t.TempDir(), "linked")
	for _, args := range [][]string{
		{"remote", "add", "origin", "https://github.com/acme/app.git"},
		{"worktree", "add", "-q", "-b", "feature", linked},
	} {
		out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	main, err := ReadHead(repo)
	require.NoError(t, err)

	h, err := ReadHead(linked)
	require.NoError(t, err)
	assert.Equal(t, Head{Ref: "refs/heads/feature", SHA: main.SHA, Origin: "https://github.com/acme/app.git"}, h)
}

// TestReadHeadOutsideTheWorkingTree holds that a directory that a symbolic
// link of the working tree puts outside it has no repo path. A repo path
// with ".." would put the scan in a project that does not exist.
func TestReadHeadOutsideTheWorkingTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symbolic links")
	}
	repo := gitbasetest.Repo(t, map[string]string{"a.txt": "a"})
	require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(repo, "out")))
	_, err := ReadHead(filepath.Join(repo, "out"))
	assert.ErrorIs(t, err, ErrNotRepository)
}

func TestSameBlobReadsALinkThrough(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "real.json"), []byte("{}"), 0o600))
	require.NoError(t, os.Symlink("real.json", filepath.Join(dir, "link.json")))
	fsys := os.DirFS(dir)
	for base, want := range map[string]bool{"{}": true, "real.json": false, "[]": false} {
		same, err := SameBlob(fsys, "link.json", plumbing.ComputeHash(plumbing.BlobObject, []byte(base)))
		require.NoError(t, err)
		assert.Equal(t, want, same, "base %q", base)
	}
}

func TestResolve(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symbolic links")
	}
	dir := gitbasetest.Repo(t, map[string]string{
		"app/AGENTS.md":     "# Rules\n",
		"app/sub/notes.md":  "x\n",
		"secret.md":         "outside\n",
		"app/docs/guide.md": "y\n",
	})
	for link, target := range map[string]string{
		"app/CLAUDE.md":    "AGENTS.md",
		"app/chain.md":     "CLAUDE.md",
		"app/docs/up.md":   "../AGENTS.md",
		"app/out.md":       "../secret.md",
		"app/abs.md":       "/etc/hostname",
		"app/dangling.md":  "missing.md",
		"app/dir.md":       "sub",
		"app/loop-a.md":    "loop-b.md",
		"app/loop-b.md":    "loop-a.md",
		"app/alias":        "docs",
		"app/via-alias.md": "alias/../AGENTS.md",
		"app/via-dir.md":   "sub/../AGENTS.md",
	} {
		require.NoError(t, os.Symlink(target, filepath.Join(dir, filepath.FromSlash(link))))
	}
	gitbasetest.Commit(t, dir)

	tree, err := Open(filepath.Join(dir, "app"), "HEAD")
	require.NoError(t, err)
	got := map[string]string{}
	require.NoError(t, tree.Walk(context.Background(), func(rel string, f *object.File) error {
		target, ok := tree.Resolve(rel, f)
		if !ok {
			got[rel] = ""
			return nil
		}
		content, err := target.Contents()
		require.NoError(t, err)
		got[rel] = content
		return nil
	}))
	assert.Equal(t, map[string]string{
		"AGENTS.md":     "# Rules\n",
		"sub/notes.md":  "x\n",
		"docs/guide.md": "y\n",
		"CLAUDE.md":     "# Rules\n",
		"chain.md":      "# Rules\n",
		"docs/up.md":    "# Rules\n",
		"out.md":        "",
		"abs.md":        "",
		"dangling.md":   "",
		"dir.md":        "",
		"loop-a.md":     "",
		"loop-b.md":     "",
		"alias":         "",
		"via-alias.md":  "",
		"via-dir.md":    "# Rules\n",
	}, got, "a link resolves only to a regular file inside the directory")
}

// TestResolveSkipsALongLinkText checks that Resolve reads no link text
// longer than PATH_MAX. The file system refuses such a link, but git
// keeps a blob of any size for one. The blob has no data, so a read of it
// panics.
func TestResolveSkipsALongLinkText(t *testing.T) {
	tree := &Tree{}
	f := &object.File{Name: "long.md", Mode: filemode.Symlink, Blob: object.Blob{Size: maxLinkText + 1}}
	_, ok := tree.Resolve("long.md", f)
	assert.False(t, ok)
}

func TestResolveFollowsAtMostMaxLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symbolic links")
	}
	dir := gitbasetest.Repo(t, map[string]string{"AGENTS.md": "# Rules\n"})
	chain := func(prefix string, links int) {
		for i := range links {
			next := fmt.Sprintf("%s%d.md", prefix, i+1)
			if i == links-1 {
				next = "AGENTS.md"
			}
			require.NoError(t, os.Symlink(next, filepath.Join(dir, fmt.Sprintf("%s%d.md", prefix, i))))
		}
	}
	chain("ok", maxLinks)
	chain("long", maxLinks+1)
	gitbasetest.Commit(t, dir)

	tree, err := Open(dir, "HEAD")
	require.NoError(t, err)
	for start, want := range map[string]bool{"ok0.md": true, "long0.md": false} {
		f, err := tree.tree.File(start)
		require.NoError(t, err)
		_, ok := tree.Resolve(start, f)
		assert.Equal(t, want, ok, start)
	}
}
