package container

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
)

// maxTarMembers is the most members that the view reads from a tar. The
// legacy torch.save format writes four.
const maxTarMembers = 1 << 10

// torchTarMembers are the members of the legacy tar format of torch.save
// that torch.load unpickles.
var torchTarMembers = []string{"sys_info", "pickle", "storages", "tensors"}

// torchTarFraming are the members that hold pickle records between raw
// bytes. The pickle view walks the records by the dialect, because a
// reader that stops at the first raw bytes misses the records after them.
var torchTarFraming = map[string]artifact.Dialect{
	"storages": artifact.DialectTorchStorages,
	"tensors":  artifact.DialectTorchTensors,
}

// scanTar finds the pickle streams of a tar, as torch.load reads the
// legacy tar format. The tar reader seeks over the data of each member, so
// the raw storage bytes cost no read.
func (a *Archive) scanTar(b *artifact.Blob) error {
	r := io.NewSectionReader(b, 0, b.Size())
	tr := tar.NewReader(r)
	for n := 0; ; n++ {
		h, err := tr.Next()
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			a.Problems = append(a.Problems, fmt.Errorf("the tar archive: %w", err))
			return budgetErr(err)
		case n >= maxTarMembers:
			a.Problems = append(a.Problems, fmt.Errorf("the tar archive has more than %d members, and vet read only those", maxTarMembers))
			return nil
		case h.Typeflag != tar.TypeReg:
			continue
		}
		off, err := r.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		head, err := readAt(r, off, int(min(h.Size, sniffLen)))
		if err != nil {
			return budgetErr(err)
		}
		if pickleCandidate(h.Name, head, Sniff(head)) || len(head) > 0 && slices.Contains(torchTarMembers, h.Name) {
			a.Members = append(a.Members, Member{Name: h.Name, Offset: off, Size: h.Size, Dialect: torchTarFraming[h.Name]})
		}
	}
}
