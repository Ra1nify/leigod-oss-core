//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	soReuseAddr      = syscall.SO_REUSEADDR
	ipTransparent    = 19 // Linux IP_TRANSPARENT
	ipRecvOrigDst    = 20 // Linux IP_RECVORIGDSTADDR
	ipOrigDstAddr    = 20 // Linux IP_ORIGDSTADDR
	udpSessionIdleTo = 90 * time.Second
)

func tproxyListenControl(network, address string, rawConn syscall.RawConn) error {
	var sockErr error
	err := rawConn.Control(func(fd uintptr) {
		if e := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReuseAddr, 1); e != nil {
			sockErr = e
			return
		}
		if e := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparent, 1); e != nil {
			sockErr = e
			return
		}
		if network == "udp4" || network == "udp" {
			if e := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipRecvOrigDst, 1); e != nil {
				sockErr = e
				return
			}
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

func dialTransparentReplyUDP(spoofSrc *net.UDPAddr) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, rawConn syscall.RawConn) error {
			var sockErr error
			err := rawConn.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReuseAddr, 1)
				if e := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparent, 1); e != nil {
					sockErr = e
					return
				}
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", spoofSrc.String())
	if err != nil {
		return nil, err
	}
	uc := pc.(*net.UDPConn)
	_ = uc.SetWriteBuffer(1 * 1024 * 1024)
	return uc, nil
}

func parseOrigDst(oob []byte) (*net.UDPAddr, error) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.SOL_IP && m.Header.Type == ipOrigDstAddr && len(m.Data) >= 8 {
			port := int(binary.BigEndian.Uint16(m.Data[2:4]))
			ip := net.IPv4(m.Data[4], m.Data[5], m.Data[6], m.Data[7])
			return &net.UDPAddr{IP: ip, Port: port}, nil
		}
	}
	return nil, errors.New("IP_ORIGDSTADDR not found in oob")
}

func (c *coreConfig) handleTProxyTCP(client *net.TCPConn) {
	defer client.Close()
	_ = client.SetNoDelay(true)

	origDst, ok := client.LocalAddr().(*net.TCPAddr)
	if !ok || origDst == nil {
		return
	}
	srcIP, srcPort, _ := net.SplitHostPort(client.RemoteAddr().String())
	c.handleSmartTCP(client, srcIP, srcPort, origDst.IP, uint16(origDst.Port), "")
}

type tproxyUDPSess struct {
	clientAddr *net.UDPAddr
	upUDP      *net.UDPConn
	ce         *connEntry
	lastActive atomic.Int64

	replyMu    sync.Mutex
	replyConns map[uint64]*net.UDPConn
	closed     atomic.Bool
}

func packAddrKey(ip4 net.IP, port int) uint64 {
	return (uint64(ip4[0]) << 40) |
		(uint64(ip4[1]) << 32) |
		(uint64(ip4[2]) << 24) |
		(uint64(ip4[3]) << 16) |
		uint64(uint16(port))
}

func (s *tproxyUDPSess) touch() {
	s.lastActive.Store(time.Now().Unix())
}

func (s *tproxyUDPSess) close() {
	if s.closed.Swap(true) {
		return
	}
	_ = s.upUDP.Close()
	s.replyMu.Lock()
	for _, rc := range s.replyConns {
		_ = rc.Close()
	}
	s.replyConns = nil
	s.replyMu.Unlock()
}

func (s *tproxyUDPSess) sendReplyToClient(realSrc *net.UDPAddr, key uint64, payload []byte) int {
	s.replyMu.Lock()
	if s.closed.Load() {
		s.replyMu.Unlock()
		return 0
	}
	rc, ok := s.replyConns[key]
	if !ok {
		// Cap cached reply sockets per client session to prevent fd exhaustion on port scans
		if len(s.replyConns) >= 64 {
			for k, old := range s.replyConns {
				_ = old.Close()
				delete(s.replyConns, k)
				break
			}
		}
		var err error
		rc, err = dialTransparentReplyUDP(realSrc)
		if err != nil {
			s.replyMu.Unlock()
			return 0
		}
		s.replyConns[key] = rc
	}
	s.replyMu.Unlock()

	wn, _ := rc.WriteToUDP(payload, s.clientAddr)
	return wn
}

func (c *coreConfig) startTProxyServer(stopCh <-chan struct{}) (net.Listener, *net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: tproxyListenControl,
	}

	// 1. TPROXY TCP listener
	tcpLn, err := lc.Listen(context.Background(), "tcp4", c.tproxyAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("tproxy tcp listen %s: %w", c.tproxyAddr, err)
	}
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				// Back off on persistent errors (e.g. EMFILE) instead of spinning.
				time.Sleep(100 * time.Millisecond)
				continue
			}
			go c.handleTProxyTCP(conn.(*net.TCPConn))
		}
	}()

	// 2. TPROXY UDP listener
	pc, err := lc.ListenPacket(context.Background(), "udp4", c.tproxyAddr)
	if err != nil {
		_ = tcpLn.Close()
		return nil, nil, fmt.Errorf("tproxy udp listen %s: %w", c.tproxyAddr, err)
	}
	udpLn := pc.(*net.UDPConn)
	_ = udpLn.SetReadBuffer(4 * 1024 * 1024)
	_ = udpLn.SetWriteBuffer(4 * 1024 * 1024)

	var sessMu sync.RWMutex
	sessions := make(map[uint64]*tproxyUDPSess)

	// Periodic idle session GC
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				sessMu.Lock()
				for k, s := range sessions {
					s.close()
					c.stats.removeConn(s.ce)
					delete(sessions, k)
				}
				sessMu.Unlock()
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-udpSessionIdleTo).Unix()
				sessMu.Lock()
				for k, s := range sessions {
					if s.lastActive.Load() < cutoff {
						s.close()
						c.stats.removeConn(s.ce)
						delete(sessions, k)
					}
				}
				sessMu.Unlock()
			}
		}
	}()

	// Main TPROXY UDP receive loop
	go func() {
		buf := make([]byte, 65535)
		oob := make([]byte, 128)
		out := make([]byte, 65535+16)
		for {
			n, oobn, _, clientAddr, err := udpLn.ReadMsgUDP(buf, oob)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			if n <= 0 || clientAddr == nil {
				continue
			}
			origDst, err := parseOrigDst(oob[:oobn])
			if err != nil {
				continue
			}
			dstIP4 := origDst.IP.To4()
			if dstIP4 == nil {
				continue
			}

			relayAddr, prefix, err := c.getOrDialUDPSession()
			if err != nil {
				if c.verbose {
					log.Printf("[TPROXY-UDP] shared session error: %v", err)
				}
				continue
			}

			clientIP4 := clientAddr.IP.To4()
			if clientIP4 == nil {
				continue
			}
			key := packAddrKey(clientIP4, clientAddr.Port)
			sessMu.RLock()
			sess := sessions[key]
			sessMu.RUnlock()

			if sess == nil {
				upUDP, err := c.dialUpstreamUDP()
				if err != nil {
					continue
				}
				ce := c.stats.addConn("udp", clientIP4.String(), strconv.Itoa(clientAddr.Port), dstIP4.String(), strconv.Itoa(origDst.Port), "", "ACC")
				c.stats.accConns.Add(1)
				sess = &tproxyUDPSess{
					clientAddr: &net.UDPAddr{IP: append(net.IP(nil), clientIP4...), Port: clientAddr.Port},
					upUDP:      upUDP,
					ce:         ce,
					replyConns: make(map[uint64]*net.UDPConn),
				}
				sess.touch()

				sessMu.Lock()
				if existing, ok := sessions[key]; ok {
					sessMu.Unlock()
					sess.close()
					c.stats.removeConn(ce)
					sess = existing
				} else {
					sessions[key] = sess
					sessMu.Unlock()

					// Spawn reader for replies from Leigod relay -> spoof back to LAN client
					go func(s *tproxyUDPSess) {
						rbuf := make([]byte, 65535)
						for {
							rn, _, rerr := s.upUDP.ReadFromUDP(rbuf)
							if rerr != nil {
								return
							}
							if rn < 10 {
								continue
							}
							atyp := rbuf[3]
							if atyp != 0x01 || rn < 10 {
								continue
							}
							realIP := net.IPv4(rbuf[4], rbuf[5], rbuf[6], rbuf[7])
							realPort := int(binary.BigEndian.Uint16(rbuf[8:10]))
							rKey := packAddrKey(realIP, realPort)
							payload := rbuf[10:rn]
							s.touch()
							wn := s.sendReplyToClient(&net.UDPAddr{IP: realIP, Port: realPort}, rKey, payload)
							if wn > 0 {
								s.ce.download.Add(int64(wn))
								c.stats.rxBytes.Add(int64(wn))
								c.stats.accBytes.Add(int64(wn))
								c.stats.udpAccBytes.Add(int64(wn))
							}
						}
					}(sess)
				}
			}

			sess.touch()
			// Always use the current shared session: node failover may have
			// replaced the relay address and prefix since this flow started.
			curRelay, curPrefix := c.currentUDPSession(relayAddr, prefix)
			// Build 6-byte Leigod prefix + 10-byte standard SOCKS5 UDP IPv4 header + payload
			copy(out[0:6], curPrefix[:])
			out[6], out[7], out[8], out[9] = 0, 0, 0, 0x01
			copy(out[10:14], dstIP4)
			binary.BigEndian.PutUint16(out[14:16], uint16(origDst.Port))
			copy(out[16:16+n], buf[:n])

			wn, werr := sess.upUDP.WriteToUDP(out[:16+n], curRelay)
			if werr != nil {
				c.noteUDPWriteError()
			} else if wn > 0 {
				c.noteUDPWriteOK()
				sess.ce.upload.Add(int64(n))
				c.stats.txBytes.Add(int64(n))
				c.stats.accBytes.Add(int64(n))
				c.stats.udpAccBytes.Add(int64(n))
			}
		}
	}()

	log.Printf("[TPROXY] native TCP+UDP listening on %s -> %s (mark=0x%x)", c.tproxyAddr, c.upstream, c.mark)
	return tcpLn, udpLn, nil
}
