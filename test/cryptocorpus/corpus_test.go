//go:build cryptocorpus

// Package cryptocorpus measures the crypto assets of vet on the pinned
// corpus of safedep/code: the parameters that vet reads, the status of a
// hand-labelled sample, the share of unknown parameters, the scan time, and
// the default scan against a binary of origin/v2. README.md says how to run
// it.
package cryptocorpus

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/report"
)

const (
	// dirEnv names the corpus directory that the fetch script of
	// safedep/code fills: <language>/<repository>.
	dirEnv = "CRYPTOCORPUS_DIR"
	// outEnv names a directory for measure.txt, perf.txt and the short
	// diffs of TestDefaultScanIsUnchanged.
	outEnv = "CRYPTOCORPUS_OUT"
	// baseEnv names a vet binary of origin/v2.
	baseEnv = "VET_BASE_BIN"
	// reposEnv limits a run to some repositories, as "go/mkcert,java/jjwt".
	reposEnv = "CRYPTOCORPUS_REPOS"
	// scanTimeout bounds one scan.
	scanTimeout = 10 * time.Minute
)

// repo is one repository of pins.txt.
type repo struct{ lang, name string }

func (r repo) dir() string { return r.lang + "/" + r.name }

var (
	binOnce sync.Once
	binDir  string
	headBin string
	binErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if binDir != "" {
		if err := os.RemoveAll(binDir); err != nil {
			fmt.Fprintln(os.Stderr, "remove the build directory:", err)
		}
	}
	os.Exit(code)
}

// corpusDir returns the corpus directory, or skips the test.
func corpusDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv(dirEnv)
	if dir == "" {
		t.Skipf("set %s to the corpus directory. README.md says how to fetch it", dirEnv)
	}
	return dir
}

// moduleRoot is the root of the vet module.
func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	return root
}

// codeDir returns the directory of safedep/code in the module cache, which
// holds pins.txt and sites.json. A bump of the pin moves both.
func codeDir(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/safedep/code")
	cmd.Dir = moduleRoot(t)
	out, err := cmd.Output()
	require.NoError(t, err, "find safedep/code in the module cache")
	return strings.TrimSpace(string(out))
}

// repos reads pins.txt of safedep/code.
func repos(t *testing.T) []repo {
	t.Helper()
	f, err := os.Open(filepath.Join(codeDir(t), "test", "callargs", "pins.txt"))
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	var out []repo
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 3 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		r := repo{lang: fields[0], name: filepath.Base(fields[1])}
		if only := os.Getenv(reposEnv); only != "" && !slices.Contains(strings.Split(only, ","), r.dir()) {
			continue
		}
		out = append(out, r)
	}
	require.NoError(t, sc.Err())
	require.NotEmpty(t, out)
	return out
}

// head builds the vet binary of this checkout one time for all tests.
func head(t *testing.T) string {
	t.Helper()
	binOnce.Do(func() {
		if binDir, binErr = os.MkdirTemp("", "cryptocorpus-"); binErr != nil {
			return
		}
		headBin = filepath.Join(binDir, "vet")
		cmd := exec.Command("go", "build", "-o", headBin, "./cmd/vet")
		cmd.Dir = moduleRoot(t)
		if out, err := cmd.CombinedOutput(); err != nil {
			binErr = fmt.Errorf("build vet: %w: %s", err, out)
		}
	})
	require.NoError(t, binErr)
	return headBin
}

// base returns the binary of origin/v2, or skips the test.
func base(t *testing.T) string {
	t.Helper()
	bin := os.Getenv(baseEnv)
	if bin == "" {
		t.Skipf("set %s to a vet binary of origin/v2", baseEnv)
	}
	return bin
}

// run is the output of one scan.
type run struct {
	stdout, stderr []byte
	took           time.Duration
}

// scan runs vet scan on a target with its own empty HOME. The closed port
// makes each SafeDep call fail in the same way, with no network. env adds
// variables, as the crypto profile.
func scan(t *testing.T, bin, target string, env []string, args ...string) run {
	t.Helper()
	home := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, append([]string{"scan", target, "--ephemeral", "--no-cache", "--mode", "plain"}, args...)...)
	cmd.Env = append(cleanEnv(home),
		"VET_CLOUD_ENDPOINTS_API=http://127.0.0.1:9",
		"VET_CLOUD_ENDPOINTS_COMMUNITY=http://127.0.0.1:9",
		"VET_PLUGINS_ACTIONREFS_ENABLED=false",
	)
	cmd.Env = append(cmd.Env, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	took := time.Since(start)
	require.NoError(t, ctx.Err(), "scan of %s ran longer than %s", target, scanTimeout)
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		require.NoError(t, err)
	}
	return run{stdout: stdout.Bytes(), stderr: stderr.Bytes(), took: took}
}

// cleanEnv is the environment of this process with no vet, SafeDep or CI
// variable, and with HOME set to home.
func cleanEnv(home string) []string {
	var out []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch {
		case name == "HOME", name == "CI", strings.HasPrefix(name, "VET_"), strings.HasPrefix(name, "SAFEDEP_"),
			strings.HasPrefix(name, "GITHUB_"), strings.HasPrefix(name, "ACTIONS_"), strings.HasPrefix(name, "GITLAB_"):
			continue
		}
		out = append(out, kv)
	}
	return append(out, "HOME="+home)
}

// readReport decodes the stdout of a scan with -o json.
func readReport(t *testing.T, out []byte) *report.Document {
	t.Helper()
	doc, err := report.Read(bytes.NewReader(out))
	require.NoError(t, err)
	return doc
}

// writeOut writes a file to the output directory, when there is one.
func writeOut(t *testing.T, name string, data []byte) {
	t.Helper()
	dir := os.Getenv(outEnv)
	if dir == "" {
		return
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
}

func sum256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
