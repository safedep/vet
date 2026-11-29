package checks

import (
	"bytes"
	"context"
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
// format of torch.save, which torch.load still reads. A member that is not
// a pickle stays unread, and its bytes cost no read.
func TestUnsafePickleOfALegacyTorchTar(t *testing.T) {
	clean := checktest.Pickle("collections.OrderedDict", "torch._utils._rebuild_tensor_v2", "torch.FloatStorage")
	weights := bytes.Repeat([]byte{0xa5}, 1<<20)
	cases := []struct {
		name    string
		members []checktest.TarMember
		want    []string
	}{
		{"a payload in the pickle member", []checktest.TarMember{
			{Name: "sys_info", Data: checktest.Pickle("builtins.dict")},
			{Name: "pickle", Data: checktest.Pickle("os.system")},
			{Name: "storages", Data: append(slices.Clone(clean), weights...)},
			{Name: "tensors", Data: clean},
		}, []string{"unsafe-pickle runs-code os.system"}},
		{"a payload in the count of the storages", []checktest.TarMember{
			{Name: "pickle", Data: clean},
			{Name: "storages", Data: append(checktest.Pickle("subprocess.Popen"), weights...)},
		}, []string{"unsafe-pickle runs-code subprocess.Popen"}},
		{"a clean file", []checktest.TarMember{
			{Name: "sys_info", Data: checktest.Pickle("builtins.dict")},
			{Name: "pickle", Data: clean},
			{Name: "storages", Data: append(slices.Clone(clean), weights...)},
		}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := checktest.Run(unsafePickle, checktest.File("model.pt", checktest.Tar(tc.members...)))
			assert.False(t, r.Partial, r.Diagnostics)
			var got []string
			for _, s := range r.Signals {
				got = append(got, s.Check+" "+string(s.Grade)+" "+s.At.Key)
			}
			assert.Equal(t, tc.want, got)
			assert.Less(t, r.Bytes, int64(len(weights)), "vet skips the raw storage bytes")
		})
	}
}
