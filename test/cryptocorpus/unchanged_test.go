//go:build cryptocorpus

package cryptocorpus

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// formats are the report formats of the E4 compare. The table goes to
// stdout, and the other formats go to files of --report from the same scan.
var formats = []string{"plain", "markdown", "sarif", "json", "cyclonedx"}

// outputs are the masked outputs of one scan, by name: stdout, stderr and
// each format.
type outputs map[string]string

// defaultScan runs a scan with no crypto profile and masks its outputs.
func defaultScan(t *testing.T, bin, target string) outputs {
	t.Helper()
	dir := t.TempDir()
	args := []string{"-o", "table"}
	for _, f := range formats {
		args = append(args, "--report", f+"="+filepath.Join(dir, f))
	}
	res := scan(t, bin, target, nil, args...)
	out := outputs{"stdout": string(res.stdout), "stderr": string(res.stderr)}
	for _, f := range formats {
		data, err := os.ReadFile(filepath.Join(dir, f))
		require.NoError(t, err)
		out[f] = string(data)
	}
	for name, s := range out {
		out[name] = mask(t, name, strings.ReplaceAll(s, dir, "OUT"))
	}
	return out
}

// masks hide the values that change from run to run: the scan id, a time,
// the tool version, an elapsed time, the CycloneDX serial number, and the
// step lines that show only when a step is slow.
var masks = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`), "UUID"},
	{regexp.MustCompile(`\b[0-9a-f]{12}\b`), "SCANID"},
	{regexp.MustCompile(`report show [0-9a-f]{6,}\b`), "report show SCANID"},
	{regexp.MustCompile(`\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-]\d\d:\d\d)?`), "TIME"},
	{regexp.MustCompile(`v?2\.0\.0-[\w.\-+]+`), "VERSION"},
	{regexp.MustCompile(`\b\d+(\.\d+)?(ms|s|m)\b`), "DURATION"},
	{regexp.MustCompile(`HOME=\S+|/tmp/\S*?/home\b`), "HOME"},
	// A step line shows its time, and a progress line of the code index
	// or of the package checks shows at all, only when the step is slow.
	{regexp.MustCompile(`(?m) in DURATION$`), ""},
	{regexp.MustCompile(`(?m)^\[INFO\] Indexing the source code: .*\n`), ""},
	{regexp.MustCompile(`(?m)^\[INFO\] Checking .*: \d+ done\n`), ""},
}

// mask hides the run values. For json it also removes crypto_assets, and
// for cyclonedx the nested components of each capability (E4).
func mask(t *testing.T, name, s string) string {
	t.Helper()
	switch name {
	case "json", "cyclonedx":
		var doc any
		require.NoError(t, json.Unmarshal([]byte(s), &doc), name)
		b, err := json.MarshalIndent(strip(doc), "", " ")
		require.NoError(t, err)
		s = string(b)
	}
	for _, m := range masks {
		s = m.re.ReplaceAllString(s, m.with)
	}
	return s
}

func strip(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		ref, _ := x["bom-ref"].(string)
		for k, e := range x {
			if k == "crypto_assets" || (k == "components" && strings.HasPrefix(ref, "xbom:")) {
				continue
			}
			out[k] = strip(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = strip(e)
		}
		return out
	}
	return v
}

// TestDefaultScanIsUnchanged gives E4: with no crypto profile, the head
// binary writes the outputs of origin/v2 on each corpus repository. It
// runs the base binary two times first, so a difference of the method
// shows apart from a difference of the code. It keeps the SHA-256 of each
// masked output, not the output.
func TestDefaultScanIsUnchanged(t *testing.T) {
	dir := corpusDir(t)
	baseBin, headBin := base(t), head(t)
	var table strings.Builder
	fmt.Fprintln(&table, "repository | outputs | base 1 = base 2 | base = head")
	equal := 0
	all := repos(t)
	for _, r := range all {
		target := filepath.Join(dir, r.dir())
		b1, b2, h := defaultScan(t, baseBin, target), defaultScan(t, baseBin, target), defaultScan(t, headBin, target)
		var noise, diff []string
		for name := range b1 {
			if sum256([]byte(b1[name])) != sum256([]byte(b2[name])) {
				noise = append(noise, name)
				writeOut(t, fmt.Sprintf("e4-noise-%s-%s.diff", strings.ReplaceAll(r.dir(), "/", "-"), name), []byte(firstDiff(b1[name], b2[name])))
				continue
			}
			if sum256([]byte(b1[name])) != sum256([]byte(h[name])) {
				diff = append(diff, name)
				writeOut(t, fmt.Sprintf("e4-%s-%s.diff", strings.ReplaceAll(r.dir(), "/", "-"), name), []byte(firstDiff(b1[name], h[name])))
			}
		}
		assert.Empty(t, noise, "%s: two runs of the base binary differ, so the mask misses a run value", r.dir())
		assert.Empty(t, diff, "%s: the head binary changes the default scan", r.dir())
		if len(noise)+len(diff) == 0 {
			equal++
		}
		fmt.Fprintf(&table, "%s | %d | %s | %s\n", r.dir(), len(b1), okList(noise), okList(diff))
	}
	fmt.Fprintf(&table, "equal: %d of %d repositories\n", equal, len(all))
	t.Log("\n" + table.String())
	writeOut(t, "e4.txt", []byte(table.String()))
}

func okList(names []string) string {
	if len(names) == 0 {
		return "equal"
	}
	return "differ: " + strings.Join(names, ", ")
}

// firstDiff gives the first lines that differ, for a reader.
func firstDiff(a, b string) string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	var out strings.Builder
	n := 0
	for i := 0; i < max(len(al), len(bl)) && n < 20; i++ {
		var x, y string
		if i < len(al) {
			x = al[i]
		}
		if i < len(bl) {
			y = bl[i]
		}
		if x != y {
			fmt.Fprintf(&out, "line %d\n- %.300s\n+ %.300s\n", i+1, x, y)
			n++
		}
	}
	return out.String()
}
