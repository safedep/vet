//go:build windows

package endpoint

import "errors"

func mkfifo(string) error { return errors.New("no FIFO on Windows") }
