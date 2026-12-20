package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestCalcRSV(t *testing.T) {
	if got := calcRSV("short"); got != 0 {
		t.Fatalf("calcRSV(short) = %d, want 0", got)
	}
	pass := "PASS123456789012"
	want := byte(0x74 - (pass[6] - 0x30) - (pass[10] - 0x30))
	if got := calcRSV(pass); got != want {
		t.Fatalf("calcRSV(%q) = %#x, want %#x", pass, got, want)
	}
}

func TestBuildLeigodHandshake(t *testing.T) {
	user := "USER123456"
	pass := "PASS123456789012"
	addr := net.IPv4(1, 2, 3, 4).To4()
	req := buildLeigodHandshake(user, pass, 0x01, 0x01, addr, 443)

	prefix := []byte{0x05, 0x04, 0x80, 0x02, 0x82, 0x83, 0x01, byte(len(user))}
	if !bytes.HasPrefix(req, prefix) {
		t.Fatalf("unexpected handshake prefix: %x", req[:len(prefix)])
	}
	off := 6 + 2 + len(user) + 1 + len(pass)
	if req[off] != 0x05 || req[off+1] != 0x01 {
		t.Fatalf("bad cmd header: %x", req[off:off+4])
	}
	if req[off+2] != calcRSV(pass) {
		t.Fatalf("bad RSV: %#x, want %#x", req[off+2], calcRSV(pass))
	}
	if req[off+3] != 0x01 {
		t.Fatalf("bad atyp: %#x", req[off+3])
	}
	if !bytes.Equal(req[off+4:off+8], addr) {
		t.Fatalf("bad addr: %x", req[off+4:off+8])
	}
	if got := binary.BigEndian.Uint16(req[len(req)-2:]); got != 443 {
		t.Fatalf("bad port: %d", got)
	}
}

func TestBuildLeigodUDPPrefix(t *testing.T) {
	p := buildLeigodUDPPrefix(net.IPv4(10, 20, 30, 41).To4())
	if p[0] != 0x01 || p[1] != 10 || p[2] != 20 || p[3] != 30 || p[4] != 41 {
		t.Fatalf("unexpected prefix: %x", p)
	}
	// Parity bits: 0x01 has bit0 set -> 0x20; 10/20/30 are even -> 0; 41 odd -> 0x02.
	if p[5] != 0x22 {
		t.Fatalf("parity byte = %#x, want 0x22", p[5])
	}
}

func buildTestDNSResponse(query []byte, ip net.IP, rcode byte) []byte {
	pos := 12
	for pos < len(query) && query[pos] != 0 {
		pos += 1 + int(query[pos])
	}
	pos++    // terminating zero
	pos += 4 // qtype + qclass

	resp := make([]byte, 0, pos+16)
	resp = append(resp, query[0:2]...) // same ID
	resp = append(resp, 0x81, 0x80|rcode)
	resp = append(resp, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
	resp = append(resp, query[12:pos]...)
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
	resp = append(resp, ip.To4()...)
	return resp
}

func TestParseDNSRespA(t *testing.T) {
	query := buildDNSQueryA("example.com")
	id := binary.BigEndian.Uint16(query[0:2])

	ip := net.IPv4(1, 2, 3, 4)
	resp := buildTestDNSResponse(query, ip, 0)
	if got := parseDNSRespA(resp, id); !got.Equal(ip) {
		t.Fatalf("parseDNSRespA = %v, want %v", got, ip)
	}
	if got := parseDNSRespA(resp, id+1); got != nil {
		t.Fatalf("mismatched ID should be rejected, got %v", got)
	}
	if got := parseDNSRespA(buildTestDNSResponse(query, ip, 3), id); got != nil {
		t.Fatalf("NXDOMAIN should be rejected, got %v", got)
	}
}

func TestPeekHostTruncatedNoPanic(t *testing.T) {
	ch := buildTestClientHello("example.com")
	for i := 0; i <= len(ch); i++ {
		_ = peekHost(ch[:i])
	}
	_ = peekHost([]byte{0x16, 0x03, 0x01, 0xff, 0xff})
	_ = peekHost([]byte("GET / HTTP/1.1\r\nHost:"))
}

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "example.com", false},
		{"cdn*.epicgames.com", "cdn1.epicgames.com", true},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"*", "anything", true},
	}
	for _, tc := range cases {
		if got := matchGlob(tc.pattern, tc.s); got != tc.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", tc.pattern, tc.s, got, tc.want)
		}
	}
}

func TestCompileDomainPattern(t *testing.T) {
	p, ok := compileDomainPattern("*.EA.com")
	if !ok || p.exact != "ea.com" || p.suffix != ".ea.com" {
		t.Fatalf("unexpected wildcard pattern: %+v ok=%v", p, ok)
	}
	p, ok = compileDomainPattern("http://x.com/path?q=1")
	if !ok || p.exact != "x.com" {
		t.Fatalf("unexpected URL pattern: %+v ok=%v", p, ok)
	}
	if _, ok := compileDomainPattern("*"); ok {
		t.Fatal("bare wildcard should be rejected")
	}
}

func TestReadSocks5AddrIPv4(t *testing.T) {
	raw := []byte{0x01, 192, 168, 1, 5, 0x1f, 0x90}
	atyp, addr, port, host, err := readSocks5Addr(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if atyp != 0x01 || !net.IP(addr).Equal(net.IPv4(192, 168, 1, 5)) || port != 8080 || host != "192.168.1.5" {
		t.Fatalf("unexpected parse: atyp=%#x addr=%v port=%d host=%s", atyp, addr, port, host)
	}
}

func TestUDPWriteErrorThreshold(t *testing.T) {
	c := &coreConfig{}
	relay := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 5000}
	c.udpSess = &udpSession{relayAddr: relay, prefix: [6]byte{1}, alive: true}

	// Below the threshold the session must survive transient write errors.
	for i := 0; i < udpWriteFailThreshold-1; i++ {
		c.noteUDPWriteError()
	}
	if !c.udpSess.alive {
		t.Fatal("session invalidated below write-error threshold")
	}
	// A successful write resets the counter.
	c.noteUDPWriteOK()
	for i := 0; i < udpWriteFailThreshold-1; i++ {
		c.noteUDPWriteError()
	}
	if !c.udpSess.alive {
		t.Fatal("session invalidated after counter reset below threshold")
	}
	// One more consecutive error crosses the threshold.
	c.noteUDPWriteError()
	if c.udpSess.alive {
		t.Fatal("session should be invalidated at write-error threshold")
	}
}

func TestUDPSessionInvalidation(t *testing.T) {
	c := &coreConfig{}
	relay := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 5000}
	c.udpSess = &udpSession{relayAddr: relay, prefix: [6]byte{1}, alive: true}

	if r, _ := c.currentUDPSession(nil, [6]byte{9}); r != relay {
		t.Fatal("expected live session to be returned")
	}

	c.invalidateUDPSession()
	if c.udpSess.alive {
		t.Fatal("expected session to be marked dead")
	}

	fallback := &net.UDPAddr{IP: net.IPv4(9, 9, 9, 9), Port: 1}
	if r, p := c.currentUDPSession(fallback, [6]byte{7}); r != fallback || p[0] != 7 {
		t.Fatal("expected fallback after invalidation")
	}
}
