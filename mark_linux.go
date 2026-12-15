//go:build linux

package main

import (
	"syscall"
)

func setSocketMark(fd uintptr, mark int) error {
	if mark <= 0 {
		return nil
	}
	return syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
}
