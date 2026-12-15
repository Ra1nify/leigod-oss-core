//go:build !linux

package main

import (
	"errors"
	"net"
)

func (c *coreConfig) startTProxyServer(stopCh <-chan struct{}) (net.Listener, *net.UDPConn, error) {
	return nil, nil, errors.New("TPROXY mode is only supported on Linux")
}
