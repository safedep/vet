//go:build cryptocorpus

package cryptocorpus

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setups are the three scans of E10.
var setups = []string{"base", "head", "head-nist"}

const perfFile = "perf.txt"

// TestPerf gives E10. Each run scans each repository one time with each
// setup and appends the times to perf.txt in CRYPTOCORPUS_OUT. It then
// prints the median of each repository over all runs in the file. Run it
// three times: one run takes about 8 minutes, and a run of the three
// together breaks the 15 minute limit of a corpus run.
func TestPerf(t *testing.T) {
	dir := corpusDir(t)
	out := os.Getenv(outEnv)
	if out == "" {
		t.Skipf("set %s: TestPerf keeps the times of each run in %s", outEnv, perfFile)
	}
	bins := map[string]string{"base": base(t), "head": head(t), "head-nist": head(t)}
	env := map[string][]string{"head-nist": {"VET_PLUGINS_CRYPTO_OPTIONS_PROFILE=nist-ir-8547"}}
	f, err := os.OpenFile(filepath.Join(out, perfFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	round := time.Now().UTC().Format(time.RFC3339)
	for i, r := range repos(t) {
		// The order of the setups turns with each repository, so a slow
		// moment of the machine does not fall on one setup.
		for j := range setups {
			s := setups[(i+j)%len(setups)]
			res := scan(t, bins[s], filepath.Join(dir, r.dir()), env[s], "-o", "json")
			_, err := fmt.Fprintf(f, "%s\t%s\t%s\t%.3f\n", round, r.dir(), s, res.took.Seconds())
			require.NoError(t, err)
		}
	}
	require.NoError(t, f.Close())
	perfReport(t, filepath.Join(out, perfFile))
}

// perfReport prints the median times of perf.txt and checks E10 when the file
// has three runs or more.
func perfReport(t *testing.T, path string) {
	t.Helper()
	times := map[string]map[string][]float64{}
	rounds := map[string]bool{}
	f, err := os.Open(path)
	require.NoError(t, err)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), "\t")
		require.Len(t, fields, 4)
		secs, err := strconv.ParseFloat(fields[3], 64)
		require.NoError(t, err)
		rounds[fields[0]] = true
		if times[fields[1]] == nil {
			times[fields[1]] = map[string][]float64{}
		}
		times[fields[1]][fields[2]] = append(times[fields[1]][fields[2]], secs)
	}
	require.NoError(t, sc.Err())
	require.NoError(t, f.Close())

	var b strings.Builder
	fmt.Fprintf(&b, "E10: median of %d runs, seconds\n", len(rounds))
	fmt.Fprintln(&b, "repository | base | head | head nist-ir-8547 | head/base | nist/base")
	sum := map[string]float64{}
	var slow []string
	repos := slices.Sorted(func(yield func(string) bool) {
		for k := range times {
			if !yield(k) {
				return
			}
		}
	})
	for _, r := range repos {
		m := map[string]float64{}
		for _, s := range setups {
			m[s] = median(times[r][s])
			sum[s] += m[s]
		}
		fmt.Fprintf(&b, "%s | %.2f | %.2f | %.2f | %s | %s\n", r, m["base"], m["head"], m["head-nist"], ratio(m["head"], m["base"]), ratio(m["head-nist"], m["base"]))
		for _, s := range []string{"head", "head-nist"} {
			if m[s] > m["base"]*1.25 && m[s]-m["base"] > 2 {
				slow = append(slow, fmt.Sprintf("%s (%s %.2f s against %.2f s)", r, s, m[s], m["base"]))
			}
		}
	}
	fmt.Fprintf(&b, "sum | %.2f | %.2f | %.2f | %s | %s\n", sum["base"], sum["head"], sum["head-nist"], ratio(sum["head"], sum["base"]), ratio(sum["head-nist"], sum["base"]))
	t.Log("\n" + b.String())
	writeOut(t, "perf-median.txt", []byte(b.String()))
	if len(rounds) < 3 {
		t.Logf("E10 needs 3 runs. %s has %d", perfFile, len(rounds))
		return
	}
	assert.LessOrEqual(t, sum["head"], sum["base"]*1.10, "E10: with no profile, at most +10 %%")
	assert.LessOrEqual(t, sum["head-nist"], sum["base"]*1.20, "E10: with nist-ir-8547, at most +20 %%")
	assert.Empty(t, slow, "E10: no repository is slower by more than 25 %% and 2 s")
}

func median(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := slices.Clone(xs)
	slices.Sort(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

func ratio(a, b float64) string {
	if b == 0 {
		return "-"
	}
	return fmt.Sprintf("%+.1f %%", 100*(a-b)/b)
}
