package checks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check/checktest"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/scan"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/split"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/pickle"
)

// runPickle runs the pickle checks on one file and returns each signal as
// "check grade key", and whether the scan is partly checked.
func runPickle(t *testing.T, name string, data []byte) ([]string, bool) {
	t.Helper()
	var got []string
	partial := false
	for _, c := range pickleChecks {
		r := checktest.Run(c, checktest.File(name, data))
		for _, s := range r.Signals {
			got = append(got, s.Check+" "+string(s.Grade)+" "+s.At.Key)
		}
		partial = partial || r.Partial
	}
	return got, partial
}

// stackGlobal is a protocol 4 stream that resolves module and name with
// STACK_GLOBAL and calls the result.
func stackGlobal(module, name string) []byte {
	u := func(s string) string { return "\x8c" + string([]byte{byte(len(s))}) + s }
	return []byte("\x80\x04" + u(module) + u(name) + "\x93)R.")
}

// TestUnsafePickleNearMisses grades the globals of real models, which must
// give no signal, next to shapes that look like them.
func TestUnsafePickleNearMisses(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want []string
	}{
		{"gpt2 and opt-125m state dict", checktest.Pickle("collections.OrderedDict", "torch._utils._rebuild_tensor_v2", "torch.FloatStorage", "torch.LongStorage"), nil},
		{"ultralytics model", checktest.Pickle("ultralytics.nn.tasks.DetectionModel", "ultralytics.nn.modules.conv.Conv", "torch.nn.modules.container.Sequential", "torch.nn.modules.conv.Conv2d", "builtins.set", "torch._utils._rebuild_parameter", "torch.Size"), nil},
		{"sklearn pipeline", checktest.Pickle("sklearn.pipeline.Pipeline", "sklearn.svm._classes.SVC", "numpy.core.multiarray._reconstruct", "numpy.ndarray", "numpy.dtype", "joblib.numpy_pickle.NumpyArrayWrapper"), nil},
		{"fairseq config", checktest.Pickle("argparse.Namespace", "omegaconf.dictconfig.DictConfig", "omegaconf.base.ContainerMetadata"), nil},
		{"a class of __main__ cannot load", checktest.Pickle("sklearn.svm._classes.SVC", "__main__.MyPipeline"), []string{"unsafe-pickle unknown unknown-globals"}},
		{"a framework function is not a class", checktest.Pickle("ultralytics.nn.tasks.attempt_load_weights"), []string{"unsafe-pickle unknown unknown-globals"}},
		{"the allowlist never matches a prefix", checktest.Pickle("torch._utils._rebuild_tensor_v2x", "collections.OrderedDictX"), []string{"unsafe-pickle unknown unknown-globals"}},
		{"a dunder walk from an allowed global", stackGlobal("torch._utils", "_rebuild_tensor_v2.__globals__"), []string{"unsafe-pickle runs-code torch._utils._rebuild_tensor_v2.__globals__"}},
		{"a dunder walk from a framework class", stackGlobal("torch.nn.modules.linear", "Linear.__init__"), []string{"unsafe-pickle runs-code torch.nn.modules.linear.Linear.__init__"}},
		{"a walk to a strong module", stackGlobal("sklearn", "os.system"), []string{"unsafe-pickle runs-code sklearn.os.system"}},
		{"a strong module in a framework prefix", checktest.Pickle("torch.serialization.load"), []string{"unsafe-pickle runs-code torch.serialization.load"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, partial := runPickle(t, "model.pkl", tc.data)
			assert.Equal(t, tc.want, got)
			assert.False(t, partial)
		})
	}
}

// TestUnsafePickleOfAPartlyReadStream gives no clean result when the
// budget stops the stream before its end.
func TestUnsafePickleOfAPartlyReadStream(t *testing.T) {
	data := append([]byte("\x80\x02"+strings.Repeat("N0", 200<<10)), checktest.Pickle("os.system")[2:]...)
	s := view.NewSession(artifact.NewBudget(artifact.Limits{Bytes: 64 << 10, Reads: 100}))
	r := scan.Run(context.Background(), s, &artifact.Artifact{Parts: []*artifact.Part{checktest.File("model.pkl", data)}}, split.All(), []check.Check{unsafePickle})
	assert.True(t, r.Partial)
	assert.Contains(t, strings.Join(r.Diagnostics, " "), "budget")
}

// TestUnsafePickleOfAZipThatDecodesPastTheBudget gives a small zip of
// highly compressed pickle members that decode to more than
// artifact.MaxDecoded together. vet stops at the budget, so the file is
// partly checked and the memory that the session holds stays bounded.
func TestUnsafePickleOfAZipThatDecodesPastTheBudget(t *testing.T) {
	const member = 64 << 20
	cases := []struct {
		name    string
		members int
		partial bool
	}{
		{"members under the budget", artifact.MaxDecoded / member, false},
		{"members over the budget", 2 * artifact.MaxDecoded / member, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			zeros := make([]byte, member)
			ms := make([]checktest.ZipMember, tc.members)
			for i := range ms {
				ms[i] = checktest.ZipMember{Name: fmt.Sprintf("archive/data%d.pkl", i), Data: zeros, Deflate: true}
			}
			data := checktest.Zip(ms...)
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			s := view.NewSession(artifact.NewBudget(scan.DefaultLimits))
			r := scan.Run(context.Background(), s, &artifact.Artifact{Parts: []*artifact.Part{checktest.File("model.pt", data)}}, split.All(), []check.Check{unsafePickle})
			runtime.GC()
			runtime.ReadMemStats(&after)
			runtime.KeepAlive(s)
			assert.Equal(t, tc.partial, r.Partial, r.Diagnostics)
			if tc.partial {
				assert.Contains(t, strings.Join(r.Diagnostics, " "), "decoded bytes")
			}
			assert.Less(t, r.Bytes, int64(len(data))+1<<20, "the read budget counts only the compressed bytes")
			assert.Less(t, int64(after.HeapAlloc)-int64(before.HeapAlloc), int64(artifact.MaxDecoded+16<<20), "the session holds at most the decoded budget")
		})
	}
}

// TestUnsafePickleGrades grades the shapes of an attack.
func TestUnsafePickleGrades(t *testing.T) {
	u := func(s string) string { return "\x8c" + string([]byte{byte(len(s))}) + s }
	cases := []struct {
		name string
		data string
		want []string
	}{
		{"a strong global that the stream calls", "\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R.", []string{"unsafe-pickle runs-code os.system"}},
		{"a strong global that the stream only imports", "\x80\x02cposix\nsystem\n.", []string{"unsafe-pickle runs-code posix.system"}},
		{
			"a global built at load time", "\x80\x04" + u("_codecs") + u("encode") + "\x93" + u("bf") + u("rot13") + "\x86R" + u("system") + "\x93.",
			[]string{`unsafe-pickle runs-code _codecs.encode("bf", "rot13")."system"`},
		},
		{
			"a call on a fetched attribute", "\x80\x04" + u("builtins") + u("getattr") + "\x93" + u("collections") + u("OrderedDict") + "\x93" + u("fromkeys") + "\x86R)R.",
			[]string{"unsafe-pickle unknown getattr:collections.OrderedDict.fromkeys", `unsafe-pickle runs-code call:builtins.getattr(collections.OrderedDict, "fromkeys")`},
		},
		{
			"a method reference", "\x80\x04" + u("builtins") + u("getattr") + "\x93" + u("collections") + u("OrderedDict") + "\x93" + u("fromkeys") + "\x86R.",
			[]string{"unsafe-pickle unknown getattr:collections.OrderedDict.fromkeys"},
		},
		{
			"getattr of a private name", "\x80\x04" + u("builtins") + u("getattr") + "\x93" + u("collections") + u("OrderedDict") + "\x93" + u("_x") + "\x86R.",
			[]string{"unsafe-pickle runs-code getattr:collections.OrderedDict._x"},
		},
		{"a break after a call that runs code", "\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R", []string{"unsafe-pickle runs-code os.system", "unsafe-pickle evasive broken-stream"}},
		{"a break with no call", "\x80\x02ccollections\nOrderedDict\n)R", []string{"unsafe-pickle unknown incomplete-stream"}},
		{"a getattr that the stream does not call", "\x80\x02cbuiltins\ngetattr\n.", []string{"unsafe-pickle unknown unknown-globals"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, partial := runPickle(t, "model.pkl", []byte(tc.data))
			assert.Equal(t, tc.want, got)
			assert.False(t, partial)
		})
	}
}

// TestUnsafePickleOfALegacyTorchTar grades the pickle streams of the tar
// format of torch.save, which torch.load still reads. The storages and
// the tensors members hold pickle records between raw bytes, and vet
// reads each record. A member whose framing does not parse is partly
// checked, never clean. A member that is not a pickle stays unread, and
// its bytes cost no read.
func TestUnsafePickleOfALegacyTorchTar(t *testing.T) {
	clean := checktest.Pickle("collections.OrderedDict", "torch._utils._rebuild_tensor_v2", "torch.FloatStorage")
	weights := bytes.Repeat([]byte{0xa5}, 1<<20)
	storage := checktest.LegacyStorage("0", "torch.FloatStorage", int64(len(weights)/4), weights)
	join := func(b ...[]byte) []byte { return bytes.Join(b, nil) }
	// A tensor with no dimensions has 16 raw bytes after its record.
	scalar := checktest.LegacyTensor("2", "0", "torch.FloatStorage")
	scalarRecord, scalarRaw := scalar[:len(scalar)-16], scalar[len(scalar)-16:]
	cases := []struct {
		name    string
		members []checktest.TarMember
		want    []string
		partial string
	}{
		{"a payload in the pickle member", []checktest.TarMember{
			{Name: "sys_info", Data: checktest.Pickle("builtins.dict")},
			{Name: "pickle", Data: checktest.Pickle("os.system")},
			{Name: "storages", Data: join(checktest.LegacyCount(1), storage, checktest.LegacyViews())},
		}, []string{"unsafe-pickle runs-code os.system"}, ""},
		{"a payload in the count of the storages", []checktest.TarMember{
			{Name: "pickle", Data: clean},
			{Name: "storages", Data: append(checktest.Pickle("subprocess.Popen"), weights...)},
		}, []string{"unsafe-pickle runs-code subprocess.Popen"}, "is not a count"},
		{"a payload in a record after the raw bytes of a storage", []checktest.TarMember{
			{Name: "pickle", Data: clean},
			{Name: "storages", Data: join(checktest.LegacyCount(2), storage, checktest.Pickle("os.system"))},
		}, []string{"unsafe-pickle runs-code os.system"}, "the raw bytes after the pickle record"},
		{"a payload in the storage views", []checktest.TarMember{
			{Name: "pickle", Data: clean},
			{Name: "storages", Data: join(checktest.LegacyCount(2), storage, storage, checktest.Pickle("os.system"))},
		}, []string{"unsafe-pickle runs-code os.system"}, ""},
		{"a payload in a record after the raw bytes of a tensor", []checktest.TarMember{
			{Name: "pickle", Data: clean},
			{Name: "tensors", Data: join(checktest.LegacyCount(2), checktest.LegacyTensor("1", "0", "torch.FloatStorage", 2, 3), checktest.Pickle("os.system"), scalarRaw)},
		}, []string{"unsafe-pickle runs-code os.system"}, ""},
		{"a storage that claims more bytes than the member holds", []checktest.TarMember{
			{Name: "pickle", Data: clean},
			{Name: "storages", Data: join(checktest.LegacyCount(1), checktest.LegacyStorage("0", "torch.FloatStorage", 1<<40, weights), checktest.LegacyViews())},
		}, nil, "past the"},
		{"a record that is not a pickle", []checktest.TarMember{
			{Name: "pickle", Data: clean},
			{Name: "storages", Data: join(checktest.LegacyCount(1), weights)},
		}, nil, "do not start a pickle record"},
		{"a storage type that torch does not have", []checktest.TarMember{
			{Name: "pickle", Data: clean},
			{Name: "storages", Data: join(checktest.LegacyCount(1), checktest.LegacyStorage("0", "torch.FloatStorag", 0, nil), checktest.LegacyViews())},
		}, []string{"unsafe-pickle unknown unknown-globals"}, "no storage type that vet knows"},
		{"a tensor with a negative ndim", []checktest.TarMember{
			{Name: "pickle", Data: clean},
			{Name: "tensors", Data: join(checktest.LegacyCount(1), scalarRecord, []byte{0xff, 0xff, 0xff, 0xff}, scalarRaw[4:])},
		}, nil, "-1 dimensions"},
		{"a clean file", []checktest.TarMember{
			{Name: "sys_info", Data: checktest.Pickle("builtins.dict")},
			{Name: "pickle", Data: clean},
			{Name: "storages", Data: join(checktest.LegacyCount(2), storage, storage, checktest.LegacyViews())},
			{Name: "tensors", Data: join(checktest.LegacyCount(2), checktest.LegacyTensor("1", "0", "torch.FloatStorage", 2, 3), checktest.LegacyTensor("2", "0", "torch.FloatStorage"))},
		}, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := checktest.Run(unsafePickle, checktest.File("model.pt", checktest.Tar(tc.members...)))
			if tc.partial == "" {
				assert.False(t, r.Partial, r.Diagnostics)
			} else {
				assert.True(t, r.Partial)
				assert.Contains(t, strings.Join(r.Diagnostics, "\n"), tc.partial)
			}
			var got []string
			for _, s := range r.Signals {
				got = append(got, s.Check+" "+string(s.Grade)+" "+s.At.Key)
			}
			assert.Equal(t, tc.want, got)
			assert.Less(t, r.Bytes, int64(len(weights)), "vet skips the raw storage bytes")
		})
	}
}

// noneFirst is a protocol 0 stream that pushes NONE and pops it before
// the payload. Its first opcode is not one that Sniff knows.
const noneFirst = "N0cos\nsystem\n(S'true'\ntR."

// TestUnsafePickleOfATorchZip grades the members of a torch zip that
// torch.load unpickles.
func TestUnsafePickleOfATorchZip(t *testing.T) {
	cases := []struct {
		name    string
		members []checktest.ZipMember
		want    []string
	}{
		{"a data.pkl that starts with NONE", []checktest.ZipMember{
			{Name: "archive/data.pkl", Data: []byte(noneFirst)},
			{Name: "archive/version", Data: []byte("3\n")},
		}, []string{"unsafe-pickle runs-code os.system"}},
		{"a text member that starts with a protocol 0 opcode", []checktest.ZipMember{
			{Name: "archive/data.pkl", Data: checktest.Pickle("collections.OrderedDict")},
			{Name: "archive/code/m.py", Data: []byte("class M:\n")},
		}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := checktest.Run(unsafePickle, checktest.File("model.pt", checktest.Zip(tc.members...)))
			assert.False(t, r.Partial, r.Diagnostics)
			var got []string
			for _, s := range r.Signals {
				got = append(got, s.Check+" "+string(s.Grade)+" "+s.At.Key)
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestUnsafePickleOfANumPyFile grades the pickle stream of a NumPy array
// whose dtype holds an object field, in an npy file and in an npz member.
// An array with no object field holds raw bytes, and vet does not read
// them as a pickle.
func TestUnsafePickleOfANumPyFile(t *testing.T) {
	mal := checktest.Pickle("os.system")
	runs := []string{"unsafe-pickle runs-code os.system"}
	cases := []struct {
		name  string
		descr string
		data  []byte
		want  []string
	}{
		{"a structured dtype with a '|O' field", "[('payload', '|O')]", mal, runs},
		{"a structured dtype with a '<O' field", "[('a', '<f8'), ('payload', '<O')]", mal, runs},
		{"a structured dtype with a '=O8' field", "[('payload', '=O8')]", mal, runs},
		{"a structured dtype with a subarray of objects", "[('payload', '(2,)>O')]", mal, runs},
		{"a structured dtype with a field in double quotes", `[("payload", "|O")]`, mal, runs},
		{"the object dtype by its name", "'object'", mal, runs},
		{"a nested structured dtype", "[('outer', [('payload', '|O')])]", mal, runs},
		{"a field name that starts with O", "[('Output', '<f8')]", make([]byte, 8), nil},
		{"a float dtype", "'<f8'", make([]byte, 8), nil},
	}
	for _, tc := range cases {
		npy := checktest.NpyOf(tc.descr, tc.data)
		files := []struct {
			name string
			data []byte
		}{
			{"model.npy", npy},
			{"model.npz", checktest.Zip(checktest.ZipMember{Name: "w.npy", Data: npy})},
		}
		for _, f := range files {
			t.Run(f.name+" "+tc.name, func(t *testing.T) {
				r := checktest.Run(unsafePickle, checktest.File(f.name, f.data))
				assert.False(t, r.Partial, r.Diagnostics)
				var got []string
				for _, s := range r.Signals {
					got = append(got, s.Check+" "+string(s.Grade)+" "+s.At.Key)
				}
				assert.Equal(t, tc.want, got)
			})
		}
	}
}

// deniedCases holds one global for each entry of pickleDenied. A "*"
// entry takes a name of the module or of a submodule.
var deniedCases = []struct{ module, name string }{
	{"builtins", "apply"},
	{"aiohttp", "request"},
	{"commands", "getoutput"},
	{"httplib", "HTTPSConnection"},
	{"logging", "FileHandler"},
	{"numpy.f2py", "crackfortran.getlincoef"},
	{"numpy.testing._private.utils", "runstring"},
	{"ssl", "get_server_certificate"},
	{"distutils.file_util", "write_file"},
	{"doctest", "debug_script"},
	{"idlelib.autocomplete", "AutoComplete.get_entity"},
	{"idlelib.calltip", "get_entity"},
	{"idlelib.debugobj", "ObjectTreeItem.SetText"},
	{"idlelib.pyshell", "ModifiedInterpreter.runcommand"},
	{"idlelib.run", "Executive.runcode"},
	{"imaplib", "IMAP4_stream"},
	{"lib2to3.pgen2.grammar", "Grammar.loads"},
	{"lib2to3.pgen2.pgen", "ParserGenerator.make_label"},
	{"test.support.script_helper", "assert_python_ok"},
	{"torch._dynamo.guards", "GuardBuilder.get"},
	{"torch._inductor.codecache", "compile_file"},
	{"torch.fx.experimental.symbolic_shapes", "ShapeEnv.evaluate_guards_expression"},
	{"torch.jit.unsupported_tensor_ops", "execWrapper"},
	{"torch.utils._config_module", "ConfigModule.load_config"},
	{"torch.utils.bottleneck.__main__", "run_cprofile"},
	{"torch.utils.collect_env", "run"},
	{"torch.utils.data.datapipes.utils.decoder", "basichandlers"},
	{"uuid", "_get_command_stdout"},
	{"_osx_support", "_read_output"},
	{"_aix_support", "_read_cmd_output"},
	{"_pyrepl", "pager.pipe_pager"},
}

// TestPickleDenied grades a global of each entry of the picklescan list
// as code that runs. Each entry is one that the strong set does not
// cover, so the grade fails without the list.
func TestPickleDenied(t *testing.T) {
	var modules []string
	for _, tc := range deniedCases {
		modules = append(modules, tc.module)
		t.Run(tc.module+"."+tc.name, func(t *testing.T) {
			got, partial := runPickle(t, "model.pkl", stackGlobal(tc.module, tc.name))
			assert.Equal(t, []string{"unsafe-pickle runs-code " + tc.module + "." + tc.name}, got)
			assert.False(t, partial)
			saved := pickleDenied
			pickleDenied = nil
			defer func() { pickleDenied = saved }()
			assert.False(t, strongGlobal(pickle.Ref{Module: tc.module, Name: tc.name}), "the strong set covers the entry, so drop it from pickleDenied")
		})
	}
	for m := range pickleDenied {
		has := slices.ContainsFunc(modules, func(c string) bool { return c == m || strings.HasPrefix(c, m+".") })
		assert.True(t, has, "pickleDenied has %s and no case in deniedCases", m)
	}
}

// TestPartialIsGradedByItsCall covers functools.partial. The picklescan
// list denies it, but the callable that partial wraps has an import of
// its own, so the check grades that import.
func TestPartialIsGradedByItsCall(t *testing.T) {
	got, _ := runPickle(t, "model.pkl", []byte("\x80\x02cfunctools\npartial\ncos\nsystem\nX\x02\x00\x00\x00id\x86R)R."))
	assert.Equal(t, []string{"unsafe-pickle runs-code os.system", `unsafe-pickle runs-code call:functools.partial(os.system, "id")`}, got)
	got, _ = runPickle(t, "model.pkl", []byte("\x80\x02cfunctools\npartial\nccollections\nOrderedDict\n\x85R."))
	assert.Empty(t, got)
}

// TestPickleGlobalsHash pins the lists of pickle_globals.go to their
// version. A stored result of the check is current only while the
// version stays the same, so a list edit with no new version would keep
// stale results.
func TestPickleGlobalsHash(t *testing.T) {
	var lines []string
	add := func(list string, items ...string) {
		for _, it := range items {
			lines = append(lines, list+" "+it)
		}
	}
	sets := map[string]map[string]bool{
		"allowed": pickleAllowed, "framework-class": pickleFrameworkClasses, "strong-name": pickleStrongNames,
		"conditional": pickleConditional, "type-loader": pickleTypeLoaders, "sensitive-attr": pickleSensitiveAttrs,
	}
	for list, set := range sets {
		add(list, slices.Collect(maps.Keys(set))...)
	}
	add("framework", pickleFrameworks...)
	add("strong-module", pickleStrongModules...)
	for m, names := range pickleDenied {
		for _, n := range names {
			add("denied", m+"."+n)
		}
	}
	slices.Sort(lines)
	h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	got := hex.EncodeToString(h[:])
	assert.Equal(t, pickleGlobalsHashes[pickleGlobalsVersion], got,
		"the pickle lists changed: raise pickleGlobalsVersion and add its row to pickleGlobalsHashes")
	assert.Less(t, pickleGlobalsVersion, 1000, "the list version must stay under the thousands of unsafePickleVersion")
	seen := map[string]int{}
	for v, hash := range pickleGlobalsHashes {
		assert.NotContains(t, seen, hash, "versions %d and %d have one hash", v, seen[hash])
		seen[hash] = v
	}
}
