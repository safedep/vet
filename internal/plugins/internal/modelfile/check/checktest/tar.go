package checktest

import (
	"archive/tar"
	"bytes"
)

// TarMember is one regular file of a tar archive.
type TarMember struct {
	Name string
	Data []byte
}

// Tar returns a tar archive of the members, as the legacy torch.save
// format writes its sys_info, pickle, storages and tensors members.
func Tar(members ...TarMember) []byte {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, m := range members {
		if err := w.WriteHeader(&tar.Header{Name: m.Name, Mode: 0o644, Size: int64(len(m.Data)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			panic(err)
		}
		if _, err := w.Write(m.Data); err != nil {
			panic(err)
		}
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}
