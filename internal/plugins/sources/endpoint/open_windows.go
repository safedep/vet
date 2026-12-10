//go:build windows

package endpoint

import "os"

// openNoBlock opens a file for reading. Windows has no FIFO in the file
// system.
func openNoBlock(path string) (*os.File, error) { return os.Open(path) }
