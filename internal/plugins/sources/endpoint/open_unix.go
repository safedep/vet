//go:build !windows

package endpoint

import "syscall"

// noBlock is the open flag that keeps a FIFO from blocking the open.
const noBlock = syscall.O_NONBLOCK
