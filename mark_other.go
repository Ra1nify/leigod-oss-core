//go:build !linux

package main

func setSocketMark(fd uintptr, mark int) error {
	return nil
}
