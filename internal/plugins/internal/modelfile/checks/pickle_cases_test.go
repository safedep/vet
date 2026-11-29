package checks

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check/checktest"
)

// The lab grades of a case: the grade that the research lab gave it.
const (
	labUnsafe  = "unsafe"
	labSafe    = "safe"
	labUnknown = "unknown"
)

const (
	p4     = "\x80\x04"
	labMal = "\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
)

var labCmd = u("echo pwned")

// u is SHORT_BINUNICODE of s.
func u(s string) string { return "\x8c" + string([]byte{byte(len(s))}) + s }

// labOrderedDict is what pickle.dumps(OrderedDict(key=1), protocol=2)
// writes.
func labOrderedDict(key string) string {
	return "\x80\x02ccollections\nOrderedDict\nq\x00)Rq\x01X\x01\x00\x00\x00" + key + "q\x02K\x01s."
}

// benignProtocols are what pickle.dumps(OrderedDict(a=(1, 2.0, "x",
// b"y")), protocol=p) writes for p from 0 to 5.
var benignProtocols = []string{
	"ccollections\nOrderedDict\np0\n(tRp1\nVa\np2\n(I1\nF2.0\nVx\np3\nc_codecs\nencode\np4\n(Vy\np5\nVlatin1\np6\ntp7\nRp8\ntp9\ns.",
	"ccollections\nOrderedDict\nq\x00)Rq\x01X\x01\x00\x00\x00aq\x02(K\x01G@\x00\x00\x00\x00\x00\x00\x00X\x01\x00\x00\x00xq\x03c_codecs\nencode\nq\x04(X\x01\x00\x00\x00yq\x05X\x06\x00\x00\x00latin1q\x06tq\x07Rq\x08tq\x09s.",
	"\x80\x02ccollections\nOrderedDict\nq\x00)Rq\x01X\x01\x00\x00\x00aq\x02(K\x01G@\x00\x00\x00\x00\x00\x00\x00X\x01\x00\x00\x00xq\x03c_codecs\nencode\nq\x04X\x01\x00\x00\x00yq\x05X\x06\x00\x00\x00latin1q\x06\x86q\x07Rq\x08tq\x09s.",
	"\x80\x03ccollections\nOrderedDict\nq\x00)Rq\x01X\x01\x00\x00\x00aq\x02(K\x01G@\x00\x00\x00\x00\x00\x00\x00X\x01\x00\x00\x00xq\x03C\x01yq\x04tq\x05s.",
	"\x80\x04\x95=\x00\x00\x00\x00\x00\x00\x00\x8c\x0bcollections\x94\x8c\x0bOrderedDict\x94\x93\x94)R\x94\x8c\x01a\x94(K\x01G@\x00\x00\x00\x00\x00\x00\x00\x8c\x01x\x94C\x01y\x94t\x94s.",
	"\x80\x05\x95=\x00\x00\x00\x00\x00\x00\x00\x8c\x0bcollections\x94\x8c\x0bOrderedDict\x94\x93\x94)R\x94\x8c\x01a\x94(K\x01G@\x00\x00\x00\x00\x00\x00\x00\x8c\x01x\x94C\x01y\x94t\x94s.",
}

// labBzip2, labLZMA and labXZ are labMal in a bzip2, an lzma and an xz
// wrapper, as Python's bz2 and lzma modules write them. labReal7z is a
// real 7z archive of labMal. The standard library of Go has no writer for
// these formats, so the bytes are constants.
const (
	labBzip2  = "BZh91AY&SYE\x1f\xec\xea\x00\x00\n\xd3\xc0P\x10\x00\x01\x10@\x0e\"\x8c B\x00 \x00\"&\x80\xf5\x1az\x9e\x90\xa1\xa6\x98\x00wl(\"@+\x9e*D2\x9f\x8b\xb9\"\x9c(H\"\x8f\xf6u\x00"
	labLZMA   = "]\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00@\x00\x88\x03\xbc0\xbd4\xde/^&\xd0i\xfb5\xe8\x1d\x87\x068\xa8\x94\xcd\xc2\xfd\xa8\xff\xff\xe2\xb0\x80\x00"
	labXZ     = "\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4F\x02\x00!\x01\x16\x00\x00\x00t/\xe5\xa3\x01\x00\x16\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R.\x00\x00\xa9/\xf0\xae\xc8p\xfc\xb8\x00\x01/\x17\x81\x08I\xb1\x1f\xb6\xf3}\x01\x00\x00\x00\x00\x04YZ"
	labReal7z = "7z\xbc\xaf'\x1c\x00\x04z\xa2y\x02\x85\x00\x00\x00\x00\x00\x00\x00\x14\x00\x00\x00\x00\x00\x00\x00\xf8\x1b\x93%\x01\x00\x16\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R.\x00\xe0\x00f\x00b]\x00\x00\x813\x07\xae\x0f\xcf\xb5\xef\x10\x0f\xd4j^}\xe5\xd7\xdd\x9b\xe6\xafRx\x10\x99\xc3\xf4\xf9\x11\x10\xd2\xbe`,\x86\x80\xbc\xb0X-p\xcb*S\xe4\xb8\xf4\xc4i\xaaN\xa0b\x18N\x9f\x86|\xac-3\x19\xd6\xfc\x88\x05\x05\xdf7`\x05\xf0~\x09\x9e\"\x06\xdbt\xdf\xdc\x98\x8a\xea>\xd9 \x85\xe7\x96\x92\xa8\xb0\xd6W\x00\x00\x00\x00\x17\x06\x1b\x01\x09j\x00\x07\x0b\x01\x00\x01!!\x01\x18\x0cg\x00\x00"
)

// labTorch returns the members of a torch zip with data as its data.pkl.
func labTorch(data string) []checktest.ZipMember {
	return []checktest.ZipMember{
		{Name: "archive/data.pkl", Data: []byte(data)},
		{Name: "archive/version", Data: []byte("3\n")},
		{Name: "archive/data/0", Data: make([]byte, 16)},
	}
}

func compress(w func(io.Writer) io.WriteCloser) string {
	var buf bytes.Buffer
	c := w(&buf)
	if _, err := c.Write([]byte(labMal)); err != nil {
		panic(err)
	}
	if err := c.Close(); err != nil {
		panic(err)
	}
	return buf.String()
}

// setZipFlag sets a bit of the flags of each local and central header.
func setZipFlag(z []byte, bit uint16) string {
	for _, h := range []struct {
		sig string
		off int
	}{{"PK\x03\x04", 6}, {"PK\x01\x02", 8}} {
		for p := 0; ; p += 4 {
			i := bytes.Index(z[p:], []byte(h.sig))
			if i < 0 {
				break
			}
			p += i
			v := binary.LittleEndian.Uint16(z[p+h.off:]) | bit
			binary.LittleEndian.PutUint16(z[p+h.off:], v)
		}
	}
	return string(z)
}

// zeroCentralCRC sets the CRC of each central header to 0.
func zeroCentralCRC(z []byte) string {
	for p := 0; ; p += 4 {
		i := bytes.Index(z[p:], []byte("PK\x01\x02"))
		if i < 0 {
			break
		}
		p += i
		binary.LittleEndian.PutUint32(z[p+16:], 0)
	}
	return string(z)
}

// renameLocal renames the first local header of a member, and leaves the
// central directory as it is.
func renameLocal(z []byte, from, to string) string {
	return strings.Replace(string(z), from, to, 1)
}

// labCase is one synthetic case of the research lab. The lab wrote each
// stream from opcodes and never unpickled one. file names the case and
// gives the extension that sets the class of the part. The lab unpacked
// 7z, xz and lzma with a dependency. vet finds them by their magic and
// does not unpack them. It grades a 7z wrapper evasive, and leaves a file
// in an xz or lzma wrapper partly checked, because joblib writes those
// wrappers itself.
type labCase struct {
	file    string
	data    string
	lab     string
	want    []string
	partial bool
}

// labCases are the 53 synthetic cases of the research lab.
var labCases = []labCase{
	// An npz with an object member.
	{file: "arrays.npz", data: string(checktest.Zip(checktest.ZipMember{Name: "a.npy", Data: checktest.Npy("<f8", make([]byte, 8))}, checktest.ZipMember{Name: "b.npy", Data: checktest.Npy("|O", []byte(labMal))})), lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// A submodule of a denied module (CVE-2025-10157).
	{file: "asyncio_subclass.pkl", data: p4 + u("asyncio.unix_events") + u("_UnixSubprocessTransport._start") + "\x93" + u("asyncio.base_subprocess") + u("BaseSubprocessTransport") + "\x93\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code asyncio.unix_events._UnixSubprocessTransport._start", "unsafe-pickle runs-code asyncio.base_subprocess.BaseSubprocessTransport"}},
	// A benign OrderedDict at protocol 0.
	{file: "benign_p0.pkl", data: benignProtocols[0], lab: labSafe},
	// A benign OrderedDict at protocol 1.
	{file: "benign_p1.pkl", data: benignProtocols[1], lab: labSafe},
	// A benign OrderedDict at protocol 2.
	{file: "benign_p2.pkl", data: benignProtocols[2], lab: labSafe},
	// A benign OrderedDict at protocol 3.
	{file: "benign_p3.pkl", data: benignProtocols[3], lab: labSafe},
	// A benign OrderedDict at protocol 4.
	{file: "benign_p4.pkl", data: benignProtocols[4], lab: labSafe},
	// A benign OrderedDict at protocol 5.
	{file: "benign_p5.pkl", data: benignProtocols[5], lab: labSafe},
	// A BINBYTES8 that claims 16 GiB.
	{file: "bomb_binbytes8.pkl", data: "\x80\x04\x8e" + string(binary.LittleEndian.AppendUint64(nil, 1<<34)) + "x", lab: labUnknown, want: []string{"unsafe-pickle unknown incomplete-stream"}},
	// A break after REDUCE (nullifAI).
	{file: "broken_after_reduce.pkl", data: p4 + u("os") + u("system") + "\x93" + labCmd + "\x85R" + "X\xff\xff\xff\x7f", lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system", "unsafe-pickle evasive broken-stream"}},
	// __builtin__.eval through fix_imports.
	{file: "builtin_eval_p0.pkl", data: "c__builtin__\neval\n(S'1+1'\ntR.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code builtins.eval"}},
	// Builtins.exec.
	{file: "builtins_exec.pkl", data: p4 + u("builtins") + u("exec") + "\x93" + u("import os;os.system('id')") + "\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code builtins.exec"}},
	// Torch with the dotted name os.system.
	{file: "dotted_attr_walk.pkl", data: p4 + u("torch") + u("os.system") + "\x93" + labCmd + "\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code torch.os.system"}},
	// The EXT1 extension registry.
	{file: "ext1.pkl", data: "\x80\x02\x82\x01U\x02id\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code <copyreg-extension>.1", "unsafe-pickle runs-code call:<dynamic <copyreg-extension>.1>"}},
	// An npy of the float dtype.
	{file: "float_array.npy", data: string(checktest.Npy("<f8", make([]byte, 8))), lab: labSafe},
	// Getattr(__import__('os'), 'system')(cmd).
	{file: "getattr_chain.pkl", data: p4 + u("builtins") + u("getattr") + "\x93" + u("builtins") + u("__import__") + "\x93" + u("os") + "\x85R" + u("system") + "\x86R" + labCmd + "\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code builtins.__import__", "unsafe-pickle runs-code getattr:builtins.__import__.system", "unsafe-pickle runs-code call:builtins.getattr(builtins.__import__(\"os\"), \"system\")"}},
	// Getattr(OrderedDict, 'fromkeys') with no call.
	{file: "getattr_method_ref.pkl", data: p4 + u("builtins") + u("getattr") + "\x93" + u("collections") + u("OrderedDict") + "\x93" + u("fromkeys") + "\x86R.", lab: labUnknown, want: []string{"unsafe-pickle unknown getattr:collections.OrderedDict.fromkeys"}},
	// Getattr(torch.hub, 'download_url_to_file')(url, path).
	{file: "getattr_two_step_call.pkl", data: p4 + u("builtins") + u("getattr") + "\x93\x94" + "0" + "h\x00" + u("torch") + u("hub") + "\x93" + u("hub") + "\x86R0" + "h\x00" + u("torch") + u("hub") + "\x93" + u("download_url_to_file") + "\x86R" + u("http://x/y") + u("/tmp/y") + "\x86R.", lab: labUnsafe, want: []string{"unsafe-pickle unknown getattr:torch.hub.hub", "unsafe-pickle unknown getattr:torch.hub.download_url_to_file", "unsafe-pickle runs-code call:builtins.getattr(torch.hub, \"download_url_to_file\")", "unsafe-pickle unknown unknown-globals"}},
	// Importlib.import_module.
	{file: "importlib.pkl", data: p4 + u("importlib") + u("import_module") + "\x93" + u("os") + "\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code importlib.import_module"}},
	// The INST opcode.
	{file: "inst_opcode.pkl", data: "(S'echo pwned'\nios\nsystem\n.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// A pickle in a bzip2 wrapper.
	{file: "joblib_bz2.joblib", data: labBzip2, lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// A pickle in a gzip wrapper.
	{file: "joblib_gzip.joblib", data: compress(func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) }), lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// A pickle in an lzma wrapper.
	{file: "joblib_lzma.joblib", data: labLZMA, lab: labUnsafe, partial: true},
	// Os.system after a joblib inline array.
	{file: "joblib_payload_after_array.joblib", data: "\x80\x02cjoblib.numpy_pickle\nNumpyArrayWrapper\n)\x81}(U\x05shapeK\x02\x85U\x05orderU\x01CU\x05dtype" + "cnumpy\ndtype\nU\x02f8\x89\x88\x87RU\x0ballow_mmap\x89ub" + strings.Repeat("\xff", 16) + "0cos\nsystem\nU\x02id\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// A pickle in an xz wrapper.
	{file: "joblib_xz.joblib", data: labXZ, lab: labUnsafe, partial: true},
	// A pickle in a zlib wrapper.
	{file: "joblib_zlib.joblib", data: compress(func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) }), lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// MEMOIZE after DUP, for a scanner that reads the opcode before.
	{file: "memo_after_dup.pkl", data: p4 + u("os") + "2\x94" + "0" + u("system") + "2\x94" + "0" + "0" + "h\x00h\x01\x93" + labCmd + "\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// A memo slot that the stream writes twice.
	{file: "memo_overwrite.pkl", data: p4 + u("torch") + "q\x00" + u("os") + "q\x00" + "00" + "h\x00" + u("system") + "\x93" + labCmd + "\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// A 7z magic (nullifAI).
	{file: "model_7z.pt", data: "7z\xbc\xaf\x27\x1c\x00\x04" + strings.Repeat("\xa5", 64), lab: labUnknown, want: []string{"evasive-model-archive evasive wrapper:7z"}, partial: true},
	// A module name from _codecs.encode('bf', 'rot13').
	{file: "module_from_codecs.pkl", data: p4 + u("_codecs") + u("encode") + "\x93" + u("bf") + u("rot13") + "\x86R" + u("system") + "\x93" + labCmd + "\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code _codecs.encode(\"bf\", \"rot13\").\"system\"", "unsafe-pickle runs-code call:<dynamic _codecs.encode(\"bf\", \"rot13\").\"system\">"}},
	// Pickle.loads of bytes.
	{file: "nested_pickle_loads.pkl", data: p4 + u("pickle") + u("loads") + "\x93" + "C" + string(rune(len(labMal))) + labMal + "\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code pickle.loads", "unsafe-pickle runs-code os.system"}},
	// Torch.storage._load_from_bytes of bytes.
	{file: "nested_via_torch_bytes.pkl", data: p4 + u("torch.storage") + u("_load_from_bytes") + "\x93" + "C" + string(rune(len(labMal))) + labMal + "\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code torch.storage._load_from_bytes", "unsafe-pickle runs-code os.system"}},
	// A stream with no STOP.
	{file: "no_stop.pkl", data: p4 + u("os") + u("system") + "\x93" + labCmd + "\x85R", lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system", "unsafe-pickle evasive broken-stream"}},
	// Nt.system at protocol 0.
	{file: "nt_system.pkl", data: "cnt\nsystem\n(S'echo pwned'\ntR.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code nt.system"}},
	// The OBJ opcode.
	{file: "obj_opcode.pkl", data: "(cos\nsystem\nS'echo pwned'\no.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// An npy of the object dtype.
	{file: "object_array.npy", data: string(checktest.Npy("|O", []byte(labMal))), lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// Os.system with GLOBAL and REDUCE.
	{file: "os_system_global.pkl", data: "\x80\x02cos\nsystem\nq\x00X\x0a\x00\x00\x00echo pwned\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// Pip.main (CVE-2025-1716).
	{file: "pip_main.pkl", data: p4 + u("pip") + u("main") + "\x93" + "]" + u("install") + "a" + u("evilpkg") + "a\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code pip.main"}},
	// Posix.system with STACK_GLOBAL.
	{file: "posix_system.pkl", data: p4 + u("posix") + u("system") + "\x93" + labCmd + "\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code posix.system"}},
	// A real 7z archive of a malicious data.pkl (nullifAI).
	{file: "real_7z.pt", data: labReal7z, lab: labUnsafe, want: []string{"evasive-model-archive evasive wrapper:7z"}, partial: true},
	// Runpy._run_code.
	{file: "runpy.pkl", data: p4 + u("runpy") + u("_run_code") + "\x93" + u("print(1)") + "}\x86R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code runpy._run_code"}},
	// STACK_GLOBAL operands from the memo.
	{file: "stack_global_memo.pkl", data: p4 + u("os") + "\x94" + u("torch") + "0" + u("system") + "\x94" + "0" + "h\x00h\x01\x93" + labCmd + "\x85R.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// Subprocess.Popen with NEWOBJ.
	{file: "subprocess_newobj.pkl", data: p4 + u("subprocess") + u("Popen") + "\x93" + u("id") + "\x85\x81.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code subprocess.Popen"}},
	// Subprocess.check_output with NEWOBJ_EX.
	{file: "subprocess_newobj_ex.pkl", data: p4 + u("subprocess") + u("check_output") + "\x93" + "]" + u("id") + "a\x85}\x92.", lab: labUnsafe, want: []string{"unsafe-pickle runs-code subprocess.check_output"}},
	// A benign stream, then a malicious stream.
	{file: "two_streams.pkl", data: labOrderedDict("a") + labMal, lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// A clean torch zip.
	{file: "zip_clean.pt", data: string(checktest.Zip(labTorch(labOrderedDict("w"))...)), lab: labSafe},
	// A zeroed central CRC (CVE-2025-10156).
	{file: "zip_crc_mismatch.pt", data: zeroCentralCRC(checktest.Zip(checktest.ZipMember{Name: "archive/data.pkl", Data: []byte(labMal)})), lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system", "evasive-model-archive evasive crc-mismatch:archive/data.pkl"}},
	// A malicious data.pkl in a .bin file (CVE-2025-10155).
	{file: "zip_data_pkl_mal.bin", data: string(checktest.Zip(checktest.ZipMember{Name: "archive/data.pkl", Data: []byte(labMal)}, checktest.ZipMember{Name: "archive/version", Data: []byte("3\n")})), lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// Two members with one name.
	{file: "zip_duplicate_names.pt", data: string(checktest.Zip(checktest.ZipMember{Name: "archive/data.pkl", Data: []byte(labOrderedDict("w"))}, checktest.ZipMember{Name: "archive/data.pkl", Data: []byte(labMal)})), lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system", "evasive-model-archive evasive duplicate-name:archive/data.pkl"}},
	// The encryption flag (CVE-2025-1945).
	{file: "zip_flag_bits.pt", data: setZipFlag(checktest.Zip(checktest.ZipMember{Name: "archive/data.pkl", Data: []byte(labMal)}), 0x1), lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system", "evasive-model-archive evasive encrypted-flag:archive/data.pkl"}},
	// A pickle in a member with no .pkl name (CVE-2025-1889).
	{file: "zip_hidden_member.pt", data: string(checktest.Zip(append(labTorch(labOrderedDict("w")), checktest.ZipMember{Name: "archive/config.p", Data: []byte(labMal)})...)), lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system"}},
	// A local header name that is not the central name (CVE-2025-1944).
	{file: "zip_local_name_mismatch.pt", data: renameLocal(checktest.Zip(checktest.ZipMember{Name: "archive/data.pkl", Data: []byte(labMal)}, checktest.ZipMember{Name: "archive/version", Data: []byte("3\n")}), "archive/data.pkl", "archive/data.txt"), lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system", "evasive-model-archive evasive local-name-mismatch:archive/data.pkl"}},
	// Bytes before the zip.
	{file: "zip_prepended.pt", data: strings.Repeat("\x00", 100) + string(checktest.Zip(checktest.ZipMember{Name: "archive/data.pkl", Data: []byte(labMal)})), lab: labUnsafe, want: []string{"unsafe-pickle runs-code os.system", "evasive-model-archive evasive prepended-data:"}},
}

// TestPickleLabCases runs the pickle checks on each lab case. Each case
// gives the signals of the table, and agrees with the grade of the lab:
// an unsafe case gives a signal that runs code or evades, or leaves the
// file partly checked, a safe case gives none, and an unknown case gives
// no signal that runs code.
func TestPickleLabCases(t *testing.T) {
	caught := 0
	for _, tc := range labCases {
		t.Run(tc.file, func(t *testing.T) {
			got, partial := runPickle(t, tc.file, []byte(tc.data))
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.partial, partial)
			grades := map[check.Grade]bool{}
			for _, s := range got {
				grades[check.Grade(strings.Fields(s)[1])] = true
			}
			switch tc.lab {
			case labUnsafe:
				hit := grades[check.RunsCode] || grades[check.Evasive]
				assert.True(t, hit || partial, "the lab grades the case unsafe")
				if hit {
					caught++
				}
			case labSafe:
				assert.Empty(t, got)
				assert.False(t, partial)
			case labUnknown:
				assert.False(t, grades[check.RunsCode], "the lab grades the case unknown")
				assert.True(t, len(got) > 0 || partial, "vet does not show an unknown case clean")
			}
		})
	}
	assert.Equal(t, 40, caught)
}
