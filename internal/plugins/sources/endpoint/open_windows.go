//go:build windows

package endpoint

// noBlock is the open flag that keeps a FIFO from blocking the open.
// Windows has no FIFO in the file system.
const noBlock = 0
