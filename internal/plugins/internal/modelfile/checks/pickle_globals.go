package checks

import (
	"slices"
	"strings"
	"unicode"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/pickle"
)

// pickleGlobalsVersion is the version of the lists in this file. Change it
// with each change to a list. The unsafe-pickle check folds it into its
// Version, so a stored result of an old list is not current.
const pickleGlobalsVersion = 3

// pickleGlobalsHashes holds the hash of the lists in this file at each
// version. TestPickleGlobalsHash fails when the lists do not give the hash
// of pickleGlobalsVersion, so a list edit needs a new version and a new
// row. Never edit an old row.
var pickleGlobalsHashes = map[int]string{
	2: "571fea8adba6839cafee241c40f455a7b04210e9236778ccd539758f1fd60761",
	3: "40adf6caeaaf2d3c276bbdb08d5d4c61a0731c4abc76b1eb07f770633de1e2e5",
}

// pickleAllowed are the globals that a model pickle calls to rebuild its
// tensors, arrays and containers. A global matches only by its exact
// module and name, never by a prefix: protocol 4 walks dotted names, so
// torch._utils with the name "_rebuild_tensor_v2.__globals__" must not
// get the trust of torch._utils._rebuild_tensor_v2.
var pickleAllowed = globals(map[string][]string{
	"collections": {"OrderedDict", "defaultdict", "Counter", "deque"},
	"builtins":    {"set", "frozenset", "slice", "complex", "bytearray", "int", "float", "str", "list", "dict", "tuple", "object", "range", "bool", "bytes"},
	"torch._utils": {
		"_rebuild_tensor", "_rebuild_tensor_v2", "_rebuild_tensor_v3", "_rebuild_parameter", "_rebuild_parameter_with_state",
		"_rebuild_qtensor", "_rebuild_sparse_tensor", "_rebuild_nested_tensor", "_rebuild_device_tensor_from_numpy", "_rebuild_meta_tensor_no_storage",
		"_rebuild_wrapper_subclass", "_rebuild_from_type_v2", "_rebuild_xla_tensor", "_rebuild_mtia_tensor",
	},
	"torch": {
		"FloatStorage", "DoubleStorage", "HalfStorage", "BFloat16Storage", "LongStorage", "IntStorage", "ShortStorage", "CharStorage",
		"ByteStorage", "BoolStorage", "ComplexFloatStorage", "ComplexDoubleStorage", "QUInt8Storage", "QInt8Storage", "QInt32Storage",
		"QUInt4x2Storage", "QUInt2x4Storage", "Size", "device", "dtype", "float32", "float16", "bfloat16", "float64", "int64", "int32", "int8", "uint8", "bool",
		"per_tensor_affine", "per_channel_affine", "contiguous_format", "channels_last", "preserve_format", "strided", "sparse_coo",
		"FloatTensor", "DoubleTensor", "HalfTensor", "BFloat16Tensor", "LongTensor", "IntTensor", "ShortTensor", "CharTensor",
		"ByteTensor", "BoolTensor",
	},
	"torch.nn.parameter":     {"Parameter"},
	"torch.serialization":    {"_get_layout"},
	"torch._tensor":          {"_rebuild_from_type_v2"},
	"numpy":                  {"dtype", "ndarray", "float64"},
	"numpy.core.multiarray":  {"_reconstruct", "scalar"},
	"numpy._core.multiarray": {"_reconstruct", "scalar"},
	"numpy.dtypes":           {"Float32DType", "Float64DType", "Int64DType", "Int32DType", "BoolDType", "UInt8DType", "Float16DType", "ObjectDType", "StrDType"},
	"_codecs":                {"encode"},
	"joblib.numpy_pickle":    {"NumpyArrayWrapper"},
	// These rebuild a number, a sparse matrix, a version string, a type
	// hint and the state of a NumPy random generator. Real sklearn and
	// torch files of the lab corpus use them.
	"numpy.random._pickle": {"__randomstate_ctor", "__generator_ctor", "__bit_generator_ctor"},
	"scipy.sparse._csr":    {"csr_matrix"},
	"torch.torch_version":  {"TorchVersion"},
	"typing":               {"Any"},
})

// pickleFrameworks are the module prefixes of the frameworks that pickle
// whole models. A class of such a module, with a name of one segment in
// CapWords after any leading underscores, rebuilds a layer or an
// estimator. A function of the module does not match, because a framework
// has loaders, such as ultralytics.nn.tasks.attempt_load_weights.
var pickleFrameworks = []string{"torch.nn.modules.", "sklearn.", "ultralytics.nn.", "omegaconf."}

// pickleFrameworkClasses are single framework classes outside those
// modules.
var pickleFrameworkClasses = globals(map[string][]string{"argparse": {"Namespace"}})

// pickleStrongModules are the modules whose globals run code, start a
// process, touch files or the network, or load another pickle. Each of
// their submodules matches too.
var pickleStrongModules = []string{
	"os", "posix", "nt", "subprocess", "runpy", "importlib", "socket", "ctypes", "pty", "shutil",
	"webbrowser", "urllib", "http", "requests", "pickle", "_pickle", "cloudpickle", "marshal", "code", "codeop", "pip",
	"multiprocessing", "asyncio", "sys", "_posixsubprocess", "_thread", "threading", "signal", "pydoc", "pdb", "bdb", "cProfile",
	"profile", "timeit", "trace", "venv", "ensurepip", "smtplib", "ftplib", "telnetlib", "_io", "io", "tempfile", "glob", "zipimport",
}

// pickleStrongNames are the single globals that run code or load another
// pickle.
var pickleStrongNames = globals(map[string][]string{
	"builtins": {
		"eval", "exec", "compile", "setattr", "delattr", "__import__", "open", "breakpoint", "input",
		"globals", "locals", "vars", "memoryview",
	},
	"dill._dill":          {"_create_code", "_create_function", "_import_module", "_get_attr", "_eval_repr", "_load", "loads"},
	"dill":                {"loads"},
	"types":               {"CodeType", "FunctionType"},
	"operator":            {"attrgetter", "methodcaller", "itemgetter"},
	"_operator":           {"attrgetter", "methodcaller", "itemgetter"},
	"torch":               {"load"},
	"torch.serialization": {"load"},
	"torch.storage":       {"_load_from_bytes"},
	"numpy":               {"load"},
	"joblib":              {"load"},
	"pkgutil":             {"resolve_name"},
})

// pickleDenied holds the entries of the _unsafe_globals list of
// picklescan that the strong set does not cover. The list is the one of
// scanner.py at the picklescan commit
// 5e7ab22cb5bc59c4276820df5153829db4c751e8. "*" takes each name of the
// module and of its submodules. Entries that pickleStrongModules or
// pickleStrongNames cover are left out, and so is functools.partial,
// which pickleConditional grades by its call. The pickle view maps
// __builtin__ to builtins, so the __builtin__ entries are left out too.
var pickleDenied = map[string][]string{
	"builtins":                              {"apply"},
	"aiohttp":                               {"*"},
	"commands":                              {"*"},
	"httplib":                               {"*"},
	"logging":                               {"FileHandler"},
	"numpy.f2py":                            {"*"},
	"numpy.testing._private.utils":          {"*"},
	"ssl":                                   {"*"},
	"distutils.file_util":                   {"*"},
	"doctest":                               {"debug_script"},
	"idlelib.autocomplete":                  {"AutoComplete.get_entity", "AutoComplete.fetch_completions"},
	"idlelib.calltip":                       {"Calltip.fetch_tip", "get_entity"},
	"idlelib.debugobj":                      {"ObjectTreeItem.SetText"},
	"idlelib.pyshell":                       {"ModifiedInterpreter.runcode", "ModifiedInterpreter.runcommand"},
	"idlelib.run":                           {"Executive.runcode"},
	"imaplib":                               {"IMAP4_stream"},
	"lib2to3.pgen2.grammar":                 {"Grammar.loads"},
	"lib2to3.pgen2.pgen":                    {"ParserGenerator.make_label"},
	"test":                                  {"*"},
	"torch._dynamo.guards":                  {"GuardBuilder.get"},
	"torch._inductor.codecache":             {"compile_file"},
	"torch.fx.experimental.symbolic_shapes": {"ShapeEnv.evaluate_guards_expression"},
	"torch.jit.unsupported_tensor_ops":      {"execWrapper"},
	"torch.utils._config_module":            {"ConfigModule.load_config"},
	"torch.utils.bottleneck.__main__":       {"run_cprofile", "run_autograd_prof"},
	"torch.utils.collect_env":               {"run"},
	"torch.utils.data.datapipes.utils.decoder": {"basichandlers"},
	"uuid":         {"*"},
	"_osx_support": {"*"},
	"_aix_support": {"*"},
	"_pyrepl":      {"*"},
}

// pickleConditional are the globals that the check grades by each call,
// not by the import. getattr(SomeClass, "forward") is how pickle stores a
// method, and functools.partial only wraps a callable with an import of
// its own.
var pickleConditional = globals(map[string][]string{"builtins": {"getattr"}, "__builtin__": {"getattr"}, "functools": {"partial"}})

// pickleTypeLoaders return a type by its name from a fixed table, so a
// call of their result builds an object of a known type.
var pickleTypeLoaders = globals(map[string][]string{"dill._dill": {"_load_type"}, "copyreg": {"_reconstructor"}})

// pickleSensitiveAttrs are the attribute names that a getattr gadget
// fetches to run code.
var pickleSensitiveAttrs = map[string]bool{
	"system": true, "popen": true, "exec": true, "eval": true, "spawn": true, "run": true, "call": true,
	"check_output": true, "Popen": true, "load": true, "loads": true, "open": true, "import_module": true, "compile": true,
}

func globals(m map[string][]string) map[string]bool {
	out := map[string]bool{}
	for mod, names := range m {
		for _, n := range names {
			out[mod+"."+n] = true
		}
	}
	return out
}

// strongGlobal reports whether a global runs code. A dotted name runs
// code when a segment is a dunder or a strong module, because protocol 4
// walks it: torch with the name "os.system" reaches os.system.
func strongGlobal(r pickle.Ref) bool {
	if pickleStrongNames[r.String()] {
		return true
	}
	for _, m := range pickleStrongModules {
		if r.Module == m || strings.HasPrefix(r.Module, m+".") {
			return true
		}
	}
	if segs := strings.Split(r.Name, "."); len(segs) > 1 {
		for i, seg := range segs {
			if strings.HasPrefix(seg, "__") || i < len(segs)-1 && slices.Contains(pickleStrongModules, seg) {
				return true
			}
		}
	}
	return denied(r)
}

func denied(r pickle.Ref) bool {
	names, ok := pickleDenied[r.Module]
	if !ok {
		parts := strings.Split(r.Module, ".")
		for i := 1; i < len(parts); i++ {
			if n := pickleDenied[strings.Join(parts[:i], ".")]; len(n) == 1 && n[0] == "*" {
				return true
			}
		}
		return false
	}
	return slices.Contains(names, "*") || slices.Contains(names, r.Name)
}

// knownGlobal reports whether a global rebuilds a value of a model: an
// exact entry of the allowlist, or a framework class.
func knownGlobal(r pickle.Ref) bool {
	k := r.String()
	if pickleAllowed[k] || pickleFrameworkClasses[k] {
		return true
	}
	name := strings.TrimLeft(r.Name, "_")
	if strings.Contains(name, ".") || name == "" || !unicode.IsUpper(rune(name[0])) {
		return false
	}
	return slices.ContainsFunc(pickleFrameworks, func(p string) bool { return strings.HasPrefix(k, p) })
}
