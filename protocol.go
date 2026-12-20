package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type udpSession struct {
	node      string
	relayAddr *net.UDPAddr
	prefix    [6]byte
	alive     bool
}

type coreConfig struct {
	mode        string // "tproxy" or "bridge"
	routingMode string // "smart", "geoip", or "global"
	rulesPath   string
	tcpFallback bool

	baseAllowMode string // off | fallback | always
	hostsMode     string // ignore | bypass | block
	tproxyAddr    string
	socks5Addr    string
	apiAddr       string
	upstream      string
	spares        []string
	user          string
	pass          string
	mark          int
	timeout       time.Duration
	verbose       bool
	selftest      bool

	nodeMu     sync.RWMutex
	activeNode string

	udpMu   sync.RWMutex
	udpSess *udpSession

	// UDP session recovery state: dials are single-flighted by udpDialMu;
	// only sustained write failures invalidate the shared session.
	udpDialMu           sync.Mutex
	udpWriteErrs        atomic.Int32
	udpLastFailLogNanos atomic.Int64

	routing *routingEngine
	stats   *statsTracker
}

func (c *coreConfig) allNodes() []string {
	c.nodeMu.RLock()
	cur := c.activeNode
	c.nodeMu.RUnlock()

	nodes := make([]string, 0, 1+len(c.spares))
	if cur != "" {
		nodes = append(nodes, cur)
	}
	if c.upstream != "" && c.upstream != cur {
		nodes = append(nodes, c.upstream)
	}
	for _, s := range c.spares {
		s = strings.TrimSpace(s)
		if s != "" && s != cur && s != c.upstream {
			nodes = append(nodes, s)
		}
	}
	return nodes
}

func (c *coreConfig) setActiveNode(node string) {
	c.nodeMu.Lock()
	c.activeNode = node
	c.nodeMu.Unlock()
	// Deliberately do NOT invalidate the shared UDP session here: the
	// relay bound to the previous node keeps serving existing UDP flows,
	// and the server rejects/ignores re-association while the first
	// session is still registered. The official client likewise keeps
	// per-peer UDP sockets alive across node failover. The session is
	// only rebuilt after sustained write failures (see noteUDPWriteError).
}

// invalidateUDPSession marks the shared UDP relay as dead so the next packet
// re-dials it. Only used after sustained write failures.
func (c *coreConfig) invalidateUDPSession() {
	c.udpMu.Lock()
	if c.udpSess != nil {
		c.udpSess.alive = false
	}
	c.udpMu.Unlock()
}

const udpWriteFailThreshold = 5

// noteUDPWriteError counts consecutive UDP send failures; at the threshold
// the shared session is invalidated once so the next packet re-dials.
func (c *coreConfig) noteUDPWriteError() {
	if c.udpWriteErrs.Add(1) >= udpWriteFailThreshold {
		c.udpWriteErrs.Store(0)
		c.invalidateUDPSession()
	}
}

func (c *coreConfig) noteUDPWriteOK() {
	c.udpWriteErrs.Store(0)
}

func (c *coreConfig) udpSessionAlive() bool {
	c.udpMu.RLock()
	defer c.udpMu.RUnlock()
	return c.udpSess != nil && c.udpSess.alive
}

func (c *coreConfig) logUDPDialFailure(err error) {
	now := time.Now().UnixNano()
	last := c.udpLastFailLogNanos.Load()
	if now-last < int64(30*time.Second) {
		return
	}
	if !c.udpLastFailLogNanos.CompareAndSwap(last, now) {
		return
	}
	log.Printf("[UDP] shared session dial failed: %v", err)
}

func (c *coreConfig) getActiveNode() string {
	c.nodeMu.RLock()
	n := c.activeNode
	c.nodeMu.RUnlock()
	if n == "" {
		return c.upstream
	}
	return n
}

func calcRSV(pass string) byte {
	if len(pass) != 16 {
		return 0
	}
	d6 := byte(pass[6] - 0x30)
	d10 := byte(pass[10] - 0x30)
	return byte(0x74 - d6 - d10)
}

func xor01(b []byte) {
	for i := range b {
		b[i] ^= 0x01
	}
}

func (c *coreConfig) dialControl(network, address string, rawConn syscall.RawConn) error {
	var sockErr error
	err := rawConn.Control(func(fd uintptr) {
		if c.mark > 0 {
			sockErr = setSocketMark(fd, c.mark)
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

func (c *coreConfig) dialUpstreamTCPNode(node string, timeout time.Duration) (*net.TCPConn, error) {
	d := &net.Dialer{
		Timeout: timeout,
		Control: c.dialControl,
	}
	conn, err := d.Dial("tcp", node)
	if err != nil {
		return nil, err
	}
	tc := conn.(*net.TCPConn)
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
	return tc, nil
}

func (c *coreConfig) dialUpstreamUDP() (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: c.dialControl,
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	uc := pc.(*net.UDPConn)
	_ = uc.SetReadBuffer(4 * 1024 * 1024)
	_ = uc.SetWriteBuffer(4 * 1024 * 1024)
	return uc, nil
}

// buildLeigodHandshake builds the pipelined Method(0x83) + RFC-1929 Auth + Cmd(RSV) packet.
func buildLeigodHandshake(user, pass string, cmd byte, atyp byte, addr []byte, port uint16) []byte {
	buf := make([]byte, 0, 6+3+len(user)+len(pass)+6+len(addr))
	buf = append(buf, 0x05, 0x04, 0x80, 0x02, 0x82, 0x83)
	buf = append(buf, 0x01, byte(len(user)))
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)
	buf = append(buf, 0x05, cmd, calcRSV(pass), atyp)
	buf = append(buf, addr...)
	buf = append(buf, byte(port>>8), byte(port&0xff))
	return buf
}

func (c *coreConfig) handshakeLeigodNode(node string, cmd byte, atyp byte, addr []byte, port uint16, timeout time.Duration) (*net.TCPConn, net.IP, uint16, error) {
	up, err := c.dialUpstreamTCPNode(node, timeout)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("dial %s: %w", node, err)
	}
	_ = up.SetDeadline(time.Now().Add(timeout))

	req := buildLeigodHandshake(c.user, c.pass, cmd, atyp, addr, port)
	if _, err := up.Write(req); err != nil {
		up.Close()
		return nil, nil, 0, fmt.Errorf("write handshake: %w", err)
	}

	var mrep [2]byte
	if _, err := io.ReadFull(up, mrep[:]); err != nil {
		up.Close()
		return nil, nil, 0, fmt.Errorf("read method reply: %w", err)
	}
	if mrep[0] != 0x05 || mrep[1] != 0x02 {
		up.Close()
		return nil, nil, 0, fmt.Errorf("unexpected method reply: %02x %02x", mrep[0], mrep[1])
	}

	var arep [2]byte
	if _, err := io.ReadFull(up, arep[:]); err != nil {
		up.Close()
		return nil, nil, 0, fmt.Errorf("read auth reply: %w", err)
	}
	if arep[0] != 0x01 || arep[1] != 0x00 {
		up.Close()
		return nil, nil, 0, fmt.Errorf("auth failed: %02x %02x", arep[0], arep[1])
	}

	var chdr [4]byte
	if _, err := io.ReadFull(up, chdr[:]); err != nil {
		up.Close()
		return nil, nil, 0, fmt.Errorf("read cmd header: %w", err)
	}
	xor01(chdr[:])
	if chdr[0] != 0x05 || chdr[1] != 0x00 {
		up.Close()
		return nil, nil, 0, fmt.Errorf("cmd rejected: ver=%02x rep=%02x atyp=%02x", chdr[0], chdr[1], chdr[3])
	}

	var addrLen int
	switch chdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	default:
		up.Close()
		return nil, nil, 0, fmt.Errorf("unsupported reply atyp: %02x", chdr[3])
	}

	tail := make([]byte, addrLen+2)
	if _, err := io.ReadFull(up, tail); err != nil {
		up.Close()
		return nil, nil, 0, fmt.Errorf("read cmd addr/port: %w", err)
	}
	xor01(tail)

	bndIP := make(net.IP, addrLen)
	copy(bndIP, tail[:addrLen])
	bndPort := binary.BigEndian.Uint16(tail[addrLen:])

	_ = up.SetDeadline(time.Time{})
	return up, bndIP, bndPort, nil
}

// handshakeLeigod tries the active node first, failing over to spare nodes on error.
func (c *coreConfig) handshakeLeigod(cmd byte, atyp byte, addr []byte, port uint16) (*net.TCPConn, string, net.IP, uint16, error) {
	nodes := c.allNodes()
	// Bound the time spent on each dead node so failover cannot stall a new
	// connection for len(nodes) * 10s.
	attemptTimeout := c.timeout
	if len(nodes) > 1 && attemptTimeout > 3*time.Second {
		attemptTimeout = 3 * time.Second
	}
	var lastErr error
	for _, node := range nodes {
		up, bndIP, bndPort, err := c.handshakeLeigodNode(node, cmd, atyp, addr, port, attemptTimeout)
		if err == nil {
			if node != c.getActiveNode() {
				log.Printf("[FAILOVER] switched active node -> %s", node)
				c.setActiveNode(node)
			}
			return up, node, bndIP, bndPort, nil
		}
		lastErr = err
		if c.verbose {
			log.Printf("[DIAL] node %s failed: %v", node, err)
		}
	}
	return nil, "", nil, 0, lastErr
}

// buildLeigodUDPPrefix returns the 6-byte prefix required by Leigod 0x83 UDP relay.
func buildLeigodUDPPrefix(bndIP4 net.IP) [6]byte {
	var p [6]byte
	p[0] = 0x01
	copy(p[1:5], bndIP4[:4])
	p[5] = ((p[0] & 1) << 5) |
		((p[1] & 1) << 4) |
		((p[2] & 1) << 3) |
		((p[3] & 1) << 2) |
		((p[4] & 1) << 1)
	return p
}

// getOrDialUDPSession maintains a singleton shared Leigod UDP_ASSOCIATE session.
func (c *coreConfig) getOrDialUDPSession() (*net.UDPAddr, [6]byte, error) {
	c.udpMu.RLock()
	if c.udpSess != nil && c.udpSess.alive {
		ra, pfx := c.udpSess.relayAddr, c.udpSess.prefix
		c.udpMu.RUnlock()
		return ra, pfx, nil
	}
	c.udpMu.RUnlock()

	// Single-flight the dial: concurrent packet bursts must not race
	// multiple UDP_ASSOCIATE handshakes (the server keeps only the latest
	// association, so racing losers invalidate the winner's token).
	// udpMu itself is only held briefly, so readers are not blocked.
	c.udpDialMu.Lock()
	defer c.udpDialMu.Unlock()

	c.udpMu.RLock()
	if c.udpSess != nil && c.udpSess.alive {
		ra, pfx := c.udpSess.relayAddr, c.udpSess.prefix
		c.udpMu.RUnlock()
		return ra, pfx, nil
	}
	c.udpMu.RUnlock()

	upCtrl, node, bndIP, bndPort, err := c.handshakeLeigod(0x03, 0x01, []byte{0, 0, 0, 0}, 0)
	if err != nil {
		c.logUDPDialFailure(err)
		return nil, [6]byte{}, err
	}

	bndIP4 := bndIP.To4()
	if bndIP4 == nil {
		bndIP4 = net.IPv4zero.To4()
	}

	upHost, _, err := net.SplitHostPort(node)
	if err != nil {
		upCtrl.Close()
		return nil, [6]byte{}, err
	}
	relayIP := net.ParseIP(upHost).To4()
	if relayIP == nil {
		if ips, rerr := net.LookupIP(upHost); rerr == nil {
			for _, ip := range ips {
				if ip4 := ip.To4(); ip4 != nil {
					relayIP = ip4
					break
				}
			}
		}
	}
	if relayIP == nil {
		upCtrl.Close()
		return nil, [6]byte{}, fmt.Errorf("cannot resolve upstream IPv4 for %s", upHost)
	}

	newSess := &udpSession{
		node:      node,
		relayAddr: &net.UDPAddr{IP: relayIP, Port: int(bndPort)},
		prefix:    buildLeigodUDPPrefix(bndIP4),
		alive:     true,
	}

	c.udpMu.Lock()
	if c.udpSess != nil && c.udpSess.alive {
		// Another goroutine finished dialing first; reuse its session.
		existing := c.udpSess
		c.udpMu.Unlock()
		upCtrl.Close()
		return existing.relayAddr, existing.prefix, nil
	}
	c.udpSess = newSess
	c.udpMu.Unlock()

	log.Printf("[UDP] shared session ready: relay=%s token=%x", newSess.relayAddr, bndIP4)

	// Leigod intentionally closes TCP ctrl right after returning the relay port;
	// drain passively. A close here is expected and must not mark the session dead.
	go func(ctrl *net.TCPConn) {
		var tmp [16]byte
		for {
			if _, err := ctrl.Read(tmp[:]); err != nil {
				_ = ctrl.Close()
				return
			}
		}
	}(upCtrl)

	return newSess.relayAddr, newSess.prefix, nil
}

func (c *coreConfig) currentUDPSession(fallbackAddr *net.UDPAddr, fallbackPrefix [6]byte) (*net.UDPAddr, [6]byte) {
	c.udpMu.RLock()
	s := c.udpSess
	c.udpMu.RUnlock()
	if s != nil && s.alive && s.relayAddr != nil {
		return s.relayAddr, s.prefix
	}
	return fallbackAddr, fallbackPrefix
}

func (c *coreConfig) copyXOR01Counted(dst io.Writer, src io.Reader, txCounter *atomic.Int64) {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			xor01(chunk)
			wn, werr := dst.Write(chunk)
			if wn > 0 {
				if txCounter != nil {
					txCounter.Add(int64(wn))
				}
				c.stats.txBytes.Add(int64(wn))
				c.stats.accBytes.Add(int64(wn))
			}
			if werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func (c *coreConfig) copyPlainCounted(dst io.Writer, src io.Reader, rxCounter *atomic.Int64, acc bool) {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			wn, werr := dst.Write(buf[:n])
			if wn > 0 {
				if rxCounter != nil {
					rxCounter.Add(int64(wn))
				}
				c.stats.rxBytes.Add(int64(wn))
				if acc {
					c.stats.accBytes.Add(int64(wn))
				}
			}
			if werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func resolveHostToATYP(host string) (byte, []byte, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return 0x01, ip4, nil
		}
		return 0x04, ip.To16(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err == nil && len(ips) > 0 {
		if ip4 := ips[0].To4(); ip4 != nil {
			return 0x01, ip4, nil
		}
	}
	ips, err = net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return 0, nil, fmt.Errorf("resolve %s failed: %w", host, err)
	}
	if ip4 := ips[0].To4(); ip4 != nil {
		return 0x01, ip4, nil
	}
	return 0x04, ips[0].To16(), nil
}
