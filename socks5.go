package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

func readSocks5Addr(r io.Reader) (byte, []byte, uint16, string, error) {
	var atypBuf [1]byte
	if _, err := io.ReadFull(r, atypBuf[:]); err != nil {
		return 0, nil, 0, "", err
	}
	atyp := atypBuf[0]
	var addr []byte
	var host string
	switch atyp {
	case 0x01:
		addr = make([]byte, 4)
		if _, err := io.ReadFull(r, addr); err != nil {
			return 0, nil, 0, "", err
		}
		host = net.IP(addr).String()
	case 0x04:
		addr = make([]byte, 16)
		if _, err := io.ReadFull(r, addr); err != nil {
			return 0, nil, 0, "", err
		}
		host = net.IP(addr).String()
	case 0x03:
		var lbuf [1]byte
		if _, err := io.ReadFull(r, lbuf[:]); err != nil {
			return 0, nil, 0, "", err
		}
		dbuf := make([]byte, int(lbuf[0]))
		if _, err := io.ReadFull(r, dbuf); err != nil {
			return 0, nil, 0, "", err
		}
		host = string(dbuf)
		var err error
		atyp, addr, err = resolveHostToATYP(host)
		if err != nil {
			return 0, nil, 0, host, err
		}
	default:
		return 0, nil, 0, "", fmt.Errorf("unsupported atyp %02x", atyp)
	}
	var pbuf [2]byte
	if _, err := io.ReadFull(r, pbuf[:]); err != nil {
		return 0, nil, 0, host, err
	}
	port := binary.BigEndian.Uint16(pbuf[:])
	return atyp, addr, port, host, nil
}

func sendSocks5Reply(w io.Writer, rep byte, ip net.IP, port uint16) error {
	var resp [10]byte
	resp[0] = 0x05
	resp[1] = rep
	resp[2] = 0x00
	resp[3] = 0x01
	if ip4 := ip.To4(); ip4 != nil {
		copy(resp[4:8], ip4)
	}
	binary.BigEndian.PutUint16(resp[8:10], port)
	_, err := w.Write(resp[:])
	return err
}

func (c *coreConfig) handleSocks5TCPConnect(client *net.TCPConn, atyp byte, addr []byte, port uint16, host string) {
	srcIP, srcPort, _ := net.SplitHostPort(client.RemoteAddr().String())
	origIP := net.IP(addr)

	// In bridge (TUN) mode, apply Smart SNI routing & TCP fallback identically to TPROXY mode
	// (while preserving direct 5438 path for exit-IP probe hosts and tproxy-mode's internal probe port).
	if c.mode == "bridge" && !c.selftest && c.routing != nil {
		knownHost := ""
		if net.ParseIP(host) == nil {
			knownHost = host
		}
		replied := false
		c.handleSmartTCPNotify(client, srcIP, srcPort, origIP, port, knownHost, func() {
			if replied {
				return
			}
			replied = true
			_ = sendSocks5Reply(client, 0x00, net.IPv4zero, 0)
		})
		if !replied {
			_ = sendSocks5Reply(client, 0x05, net.IPv4zero, 0)
		}
		return
	}

	up, _, _, _, err := c.handshakeLeigod(0x01, atyp, addr, port)
	if err != nil {
		if c.verbose {
			log.Printf("[S5-TCP] %s:%d handshake failed: %v", host, port, err)
		}
		_ = sendSocks5Reply(client, 0x05, net.IPv4zero, 0)
		return
	}
	defer up.Close()

	if err := sendSocks5Reply(client, 0x00, net.IPv4zero, 0); err != nil {
		return
	}

	dstIP := origIP.String()
	ce := c.stats.addConn("tcp", srcIP, srcPort, dstIP, strconv.Itoa(int(port)), host, "ACC")
	defer c.stats.removeConn(ce)
	c.stats.accConns.Add(1)
	c.relayLeigodTCP(client, up, ce)
}

func (c *coreConfig) handleSocks5UDPAssociate(client *net.TCPConn) {
	relayAddr, prefix, err := c.getOrDialUDPSession()
	if err != nil {
		if c.verbose {
			log.Printf("[S5-UDP] associate failed: %v", err)
		}
		_ = sendSocks5Reply(client, 0x01, net.IPv4zero, 0)
		return
	}

	localUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = sendSocks5Reply(client, 0x01, net.IPv4zero, 0)
		return
	}
	defer localUDP.Close()
	_ = localUDP.SetReadBuffer(4 * 1024 * 1024)
	_ = localUDP.SetWriteBuffer(4 * 1024 * 1024)

	upUDP, err := c.dialUpstreamUDP()
	if err != nil {
		_ = sendSocks5Reply(client, 0x01, net.IPv4zero, 0)
		return
	}
	defer upUDP.Close()

	localAddr := localUDP.LocalAddr().(*net.UDPAddr)
	if err := sendSocks5Reply(client, 0x00, localAddr.IP, uint16(localAddr.Port)); err != nil {
		return
	}

	srcIP, srcPort, _ := net.SplitHostPort(client.RemoteAddr().String())
	ce := c.stats.addConn("udp", srcIP, srcPort, relayAddr.IP.String(), strconv.Itoa(relayAddr.Port), "socks5-udp", "ACC")
	defer c.stats.removeConn(ce)

	var clientUDPMu sync.RWMutex
	var clientUDPAddr *net.UDPAddr

	var once sync.Once
	closeAll := func() {
		once.Do(func() {
			_ = localUDP.Close()
			_ = upUDP.Close()
			_ = client.Close()
		})
	}

	go func() {
		var tmp [16]byte
		for {
			if _, err := client.Read(tmp[:]); err != nil {
				closeAll()
				return
			}
		}
	}()

	go func() {
		buf := make([]byte, 65535)
		for {
			n, _, err := upUDP.ReadFromUDP(buf)
			if err != nil {
				closeAll()
				return
			}
			if n < 10 {
				continue
			}
			buf[0] = 0
			buf[1] = 0
			clientUDPMu.RLock()
			dst := clientUDPAddr
			clientUDPMu.RUnlock()
			if dst != nil {
				wn, _ := localUDP.WriteToUDP(buf[:n], dst)
				if wn > 0 {
					ce.download.Add(int64(wn))
					c.stats.rxBytes.Add(int64(wn))
					c.stats.accBytes.Add(int64(wn))
					c.stats.udpAccBytes.Add(int64(wn))
				}
			}
		}
	}()

	buf := make([]byte, 65535)
	// Domain-form requests rewrite to a longer header (ATYP + addr + port),
	// so reserve more than the plain 6-byte prefix + SOCKS5 header.
	out := make([]byte, 65535+64)
	var lastRedial time.Time
	for {
		n, src, err := localUDP.ReadFromUDP(buf)
		if err != nil {
			closeAll()
			return
		}
		if n < 10 {
			continue
		}
		clientUDPMu.Lock()
		clientUDPAddr = src
		clientUDPMu.Unlock()

		if !c.udpSessionAlive() && time.Since(lastRedial) >= time.Second {
			lastRedial = time.Now()
			if ra, pfx, rerr := c.getOrDialUDPSession(); rerr == nil {
				relayAddr, prefix = ra, pfx
			}
		}
		curRelay, curPrefix := c.currentUDPSession(relayAddr, prefix)
		atyp := buf[3]
		var pkt []byte
		if atyp == 0x01 || atyp == 0x04 {
			copy(out[:6], curPrefix[:])
			copy(out[6:6+n], buf[:n])
			out[6], out[7], out[8] = 0, 0, 0
			pkt = out[:6+n]
		} else if atyp == 0x03 {
			dlen := int(buf[4])
			if n < 5+dlen+2 {
				continue
			}
			host := string(buf[5 : 5+dlen])
			portBytes := buf[5+dlen : 7+dlen]
			payload := buf[7+dlen : n]
			ratyp, raddr, err := resolveHostToATYP(host)
			if err != nil {
				continue
			}
			copy(out[:6], curPrefix[:])
			out[6], out[7], out[8], out[9] = 0, 0, 0, ratyp
			off := 10
			copy(out[off:], raddr)
			off += len(raddr)
			copy(out[off:], portBytes)
			off += 2
			copy(out[off:], payload)
			off += len(payload)
			pkt = out[:off]
		} else {
			continue
		}
		wn, werr := upUDP.WriteToUDP(pkt, curRelay)
		if werr != nil {
			c.noteUDPWriteError()
		} else if wn > 0 {
			c.noteUDPWriteOK()
			ce.upload.Add(int64(wn))
			c.stats.txBytes.Add(int64(wn))
			c.stats.accBytes.Add(int64(wn))
			c.stats.udpAccBytes.Add(int64(wn))
		}
	}
}

func (c *coreConfig) handleSocks5Client(conn net.Conn) {
	tc := conn.(*net.TCPConn)
	defer tc.Close()
	_ = tc.SetNoDelay(true)

	var hdr [2]byte
	if _, err := io.ReadFull(tc, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(tc, methods); err != nil {
		return
	}
	if _, err := tc.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var reqHdr [3]byte
	if _, err := io.ReadFull(tc, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
		return
	}
	cmd := reqHdr[1]
	atyp, addr, port, host, err := readSocks5Addr(tc)
	if err != nil {
		_ = sendSocks5Reply(tc, 0x04, net.IPv4zero, 0)
		return
	}

	switch cmd {
	case 0x01:
		c.handleSocks5TCPConnect(tc, atyp, addr, port, host)
	case 0x03:
		c.handleSocks5UDPAssociate(tc)
	default:
		_ = sendSocks5Reply(tc, 0x07, net.IPv4zero, 0)
	}
}

func (c *coreConfig) startSocks5Server() (net.Listener, error) {
	if c.socks5Addr == "" {
		return nil, nil
	}
	ln, err := net.Listen("tcp", c.socks5Addr)
	if err != nil {
		return nil, err
	}
	log.Printf("[SOCKS5] listening on %s -> %s (mark=0x%x)", ln.Addr(), c.upstream, c.mark)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				// Back off on persistent errors (e.g. EMFILE) instead of spinning.
				time.Sleep(100 * time.Millisecond)
				continue
			}
			go c.handleSocks5Client(conn)
		}
	}()
	return ln, nil
}
