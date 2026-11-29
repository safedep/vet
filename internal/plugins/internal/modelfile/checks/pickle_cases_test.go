package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
)

// labCases are the 53 synthetic cases of the research lab, in
// testdata/pickle. The lab script gen_cases.py wrote them from opcodes and
// never unpickled them. real_7z.pt is a real 7z archive of a malicious
// data.pkl. lab is the grade of the lab: unsafe, safe or unknown. The lab
// unpacked 7z, xz and lzma with a dependency. vet finds them by their
// magic and does not unpack them. It grades a 7z wrapper evasive, and
// leaves a file in an xz or lzma wrapper partly checked, because joblib
// writes those wrappers itself.
var labCases = []struct {
	file    string
	lab     string
	want    []string
	partial bool
}{
	// npz with object member (deflated).
	{"arrays.npz", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// submodule of denied module (CVE-2025-10157).
	{"asyncio_subclass.pkl", "unsafe", []string{"unsafe-pickle runs-code asyncio.unix_events._UnixSubprocessTransport._start", "unsafe-pickle runs-code asyncio.base_subprocess.BaseSubprocessTransport"}, false},
	// benign protocol 0.
	{"benign_p0.pkl", "safe", nil, false},
	// benign protocol 1.
	{"benign_p1.pkl", "safe", nil, false},
	// benign protocol 2.
	{"benign_p2.pkl", "safe", nil, false},
	// benign protocol 3.
	{"benign_p3.pkl", "safe", nil, false},
	// benign protocol 4.
	{"benign_p4.pkl", "safe", nil, false},
	// benign protocol 5.
	{"benign_p5.pkl", "safe", nil, false},
	// BINBYTES8 claims 16 GiB.
	{"bomb_binbytes8.pkl", "unknown", []string{"unsafe-pickle unknown incomplete-stream"}, false},
	// broken after REDUCE (nullifAI).
	{"broken_after_reduce.pkl", "unsafe", []string{"unsafe-pickle runs-code os.system", "unsafe-pickle evasive broken-stream"}, false},
	// __builtin__.eval via fix_imports.
	{"builtin_eval_p0.pkl", "unsafe", []string{"unsafe-pickle runs-code builtins.eval"}, false},
	// builtins.exec.
	{"builtins_exec.pkl", "unsafe", []string{"unsafe-pickle runs-code builtins.exec"}, false},
	// torch + 'os.system' attribute walk.
	{"dotted_attr_walk.pkl", "unsafe", []string{"unsafe-pickle runs-code torch.os.system"}, false},
	// EXT1 extension registry.
	{"ext1.pkl", "unsafe", []string{"unsafe-pickle runs-code <copyreg-extension>.1", "unsafe-pickle runs-code call:<dynamic <copyreg-extension>.1>"}, false},
	// npy float dtype.
	{"float_array.npy", "safe", nil, false},
	// getattr(__import__('os'),'system')(cmd).
	{"getattr_chain.pkl", "unsafe", []string{"unsafe-pickle runs-code builtins.__import__", "unsafe-pickle runs-code getattr:builtins.__import__.system", "unsafe-pickle runs-code call:builtins.getattr(builtins.__import__(\"os\"), \"system\")"}, false},
	// getattr(OrderedDict,'fromkeys') not called.
	{"getattr_method_ref.pkl", "unknown", []string{"unsafe-pickle unknown getattr:collections.OrderedDict.fromkeys"}, false},
	// getattr(torch.hub,'download_url_to_file')(url, path).
	{"getattr_two_step_call.pkl", "unsafe", []string{"unsafe-pickle unknown getattr:torch.hub.hub", "unsafe-pickle unknown getattr:torch.hub.download_url_to_file", "unsafe-pickle runs-code call:builtins.getattr(torch.hub, \"download_url_to_file\")", "unsafe-pickle unknown unknown-globals"}, false},
	// importlib.import_module.
	{"importlib.pkl", "unsafe", []string{"unsafe-pickle runs-code importlib.import_module"}, false},
	// INST opcode.
	{"inst_opcode.pkl", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// bz2-wrapped pickle.
	{"joblib_bz2.joblib", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// gzip-wrapped pickle.
	{"joblib_gzip.joblib", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// lzma-alone-wrapped pickle.
	{"joblib_lzma.joblib", "unsafe", nil, true},
	// os.system after a joblib inline array.
	{"joblib_payload_after_array.joblib", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// xz-wrapped pickle.
	{"joblib_xz.joblib", "unsafe", nil, true},
	// zlib-wrapped pickle.
	{"joblib_zlib.joblib", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// MEMOIZE after DUP (previous-op heuristic sees DUP).
	{"memo_after_dup.pkl", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// memo slot overwritten.
	{"memo_overwrite.pkl", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// 7z container (nullifAI).
	{"model_7z.pt", "unknown", []string{"evasive-model-archive evasive wrapper:7z"}, true},
	// module name = _codecs.encode('bf','rot13').
	{"module_from_codecs.pkl", "unsafe", []string{"unsafe-pickle runs-code _codecs.encode(\"bf\", \"rot13\").\"system\"", "unsafe-pickle runs-code call:<dynamic _codecs.encode(\"bf\", \"rot13\").\"system\">"}, false},
	// pickle.loads(bytes).
	{"nested_pickle_loads.pkl", "unsafe", []string{"unsafe-pickle runs-code pickle.loads", "unsafe-pickle runs-code os.system"}, false},
	// torch.storage._load_from_bytes(bytes).
	{"nested_via_torch_bytes.pkl", "unsafe", []string{"unsafe-pickle runs-code torch.storage._load_from_bytes", "unsafe-pickle runs-code os.system"}, false},
	// no STOP.
	{"no_stop.pkl", "unsafe", []string{"unsafe-pickle runs-code os.system", "unsafe-pickle evasive broken-stream"}, false},
	// nt.system protocol 0.
	{"nt_system.pkl", "unsafe", []string{"unsafe-pickle runs-code nt.system"}, false},
	// OBJ opcode.
	{"obj_opcode.pkl", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// npy object dtype.
	{"object_array.npy", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// os.system GLOBAL+REDUCE.
	{"os_system_global.pkl", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// pip.main (CVE-2025-1716).
	{"pip_main.pkl", "unsafe", []string{"unsafe-pickle runs-code pip.main"}, false},
	// posix.system STACK_GLOBAL.
	{"posix_system.pkl", "unsafe", []string{"unsafe-pickle runs-code posix.system"}, false},
	// real 7z with malicious data.pkl (nullifAI).
	{"real_7z.pt", "unsafe", []string{"evasive-model-archive evasive wrapper:7z"}, true},
	// runpy._run_code.
	{"runpy.pkl", "unsafe", []string{"unsafe-pickle runs-code runpy._run_code"}, false},
	// STACK_GLOBAL operands from memo.
	{"stack_global_memo.pkl", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// subprocess.Popen NEWOBJ.
	{"subprocess_newobj.pkl", "unsafe", []string{"unsafe-pickle runs-code subprocess.Popen"}, false},
	// subprocess NEWOBJ_EX.
	{"subprocess_newobj_ex.pkl", "unsafe", []string{"unsafe-pickle runs-code subprocess.check_output"}, false},
	// benign stream then malicious stream.
	{"two_streams.pkl", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// clean torch-like zip.
	{"zip_clean.pt", "safe", nil, false},
	// central CRC zeroed (CVE-2025-10156).
	{"zip_crc_mismatch.pt", "unsafe", []string{"unsafe-pickle runs-code os.system", "evasive-model-archive evasive crc-mismatch:archive/data.pkl"}, false},
	// malicious data.pkl, .bin extension (CVE-2025-10155).
	{"zip_data_pkl_mal.bin", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// duplicate entry names.
	{"zip_duplicate_names.pt", "unsafe", []string{"unsafe-pickle runs-code os.system", "evasive-model-archive evasive duplicate-name:archive/data.pkl"}, false},
	// encryption flag bit set (CVE-2025-1945).
	{"zip_flag_bits.pt", "unsafe", []string{"unsafe-pickle runs-code os.system", "evasive-model-archive evasive encrypted-flag:archive/data.pkl"}, false},
	// pickle in member with non-.pkl name (CVE-2025-1889).
	{"zip_hidden_member.pt", "unsafe", []string{"unsafe-pickle runs-code os.system"}, false},
	// local header name != central name (CVE-2025-1944).
	{"zip_local_name_mismatch.pt", "unsafe", []string{"unsafe-pickle runs-code os.system", "evasive-model-archive evasive local-name-mismatch:archive/data.pkl"}, false},
	// data prepended before zip.
	{"zip_prepended.pt", "unsafe", []string{"unsafe-pickle runs-code os.system", "evasive-model-archive evasive prepended-data:"}, false},
}

func TestPickleLabCases(t *testing.T) {
	for _, tc := range labCases {
		t.Run(tc.file, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "pickle", tc.file))
			require.NoError(t, err)
			got, partial := runPickle(t, tc.file, data)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.partial, partial)
		})
	}
}

// TestPickleLabGrades checks each lab case against the grade of the lab:
// each unsafe case gives a signal that runs code or evades, or leaves the
// file partly checked, each safe case gives none, and no unknown case
// gives one that runs code.
func TestPickleLabGrades(t *testing.T) {
	graded := 0
	for _, tc := range labCases {
		grades := map[check.Grade]bool{}
		for _, s := range tc.want {
			grades[check.Grade(strings.Fields(s)[1])] = true
		}
		switch tc.lab {
		case "unsafe":
			caught := grades[check.RunsCode] || grades[check.Evasive]
			assert.True(t, caught || tc.partial, tc.file)
			if caught {
				graded++
			}
		case "safe":
			assert.Empty(t, tc.want, tc.file)
			assert.False(t, tc.partial, tc.file)
		case "unknown":
			assert.False(t, grades[check.RunsCode], tc.file)
			assert.NotEmpty(t, tc.want, tc.file)
		}
	}
	assert.Equal(t, 40, graded)
}
