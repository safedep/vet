//go:build !windows

package endpoint

import (
	"os"
	"syscall"
)

// openNoBlock opens a file for reading. A FIFO does not block the open.
func openNoBlock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
