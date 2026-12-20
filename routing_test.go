package main

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func buildTestClientHello(sni string) []byte {
	// Minimal valid TLS 1.2 ClientHello with SNI extension
	sniBytes := []byte(sni)
	var sniExt bytes.Buffer
	// Extension type 0x0000
	sniExt.Write([]byte{0x00, 0x00})
	// Extension len = 2 (list len) + 1 (type) + 2 (name len) + len(sni)
	extLen := 2 + 1 + 2 + len(sniBytes)
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(extLen))
	// Server Name List len = 1 + 2 + len(sni)
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(1+2+len(sniBytes)))
	sniExt.WriteByte(0x00) // host_name
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)))
	sniExt.Write(sniBytes)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})             // TLS 1.2
	body.Write(make([]byte, 32))               // Random
	body.WriteByte(0x00)                       // SessionID len = 0
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // CipherSuites
	body.Write([]byte{0x01, 0x00})             // CompressionMethods
	_ = binary.Write(&body, binary.BigEndian, uint16(sniExt.Len()))
	body.Write(sniExt.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	hsLen := body.Len()
	hs.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func makeTestLRS1(text string) string {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write([]byte(text))
	_ = zw.Close()
	return "lrs1" + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestPeekHostSNIAndHTTP(t *testing.T) {
	ch := buildTestClientHello("www.google.com.hk")
	if got := peekHost(ch); got != "www.google.com.hk" {
		t.Fatalf("expected www.google.com.hk, got %q", got)
	}
	ch2 := buildTestClientHello("santiago-prod-wgw-envoy.ops.dice.se")
	if got := peekHost(ch2); got != "santiago-prod-wgw-envoy.ops.dice.se" {
		t.Fatalf("expected santiago-prod-wgw-envoy.ops.dice.se, got %q", got)
	}
	httpReq := []byte("GET / HTTP/1.1\r\nHost: Portal.Battlefield.com:80\r\nConnection: close\r\n\r\n")
	if got := peekHost(httpReq); got != "portal.battlefield.com" {
		t.Fatalf("expected portal.battlefield.com, got %q", got)
	}
}

func TestLRS1AndSmartRoutingDecision(t *testing.T) {
	lrs1 := makeTestLRS1(`
bf6.exe
sublinedomain=signin.ea.com;custom-lobby.example-game.net
b=cdn-dl.example-game.net,*.steamcontent.com
w=portal.battlefield.com,*.dice.se
`)
	tmpDir := t.TempDir()
	rulesPath := filepath.Join(tmpDir, "rules.json")
	payload, _ := json.Marshal(rulesFilePayload{
		LRS1Blobs:   []string{lrs1},
		CustomAllow: []string{"my-private-game.org"},
		CustomDeny:  []string{"bypass.ea.com"},
	})
	if err := os.WriteFile(rulesPath, payload, 0644); err != nil {
		t.Fatal(err)
	}

	re := newRoutingEngine(routingModeSmart, true, rulesPath, baseAllowOff, hostsIgnore)
	if re.lrs1AllowCount < 1 {
		t.Fatalf("expected lrs1 allow rules loaded, got %d", re.lrs1AllowCount)
	}

	cases := []struct {
		host   string
		fakeIP bool
		want   string
	}{
		{"www.google.com.hk", true, "bypass"},
		{"www.google.com.hk", false, "bypass"},
		{"www.youtube.com", true, "bypass"},
		{"signin.ea.com", true, "acc"},
		{"santiago-prod-wgw-envoy.ops.dice.se", true, "acc"},
		{"custom-lobby.example-game.net", false, "acc"},
		{"cdn-dl.example-game.net", false, "bypass"},
		{"cache1-tyo1.steamcontent.com", false, "bypass"},
		{"my-private-game.org", false, "acc"},
		{"bypass.ea.com", false, "bypass"}, // customDeny overrides *.ea.com
		{"ipwho.is", false, "acc"},         // exit-IP probe always acc
	}
	for _, tc := range cases {
		got := re.decideWeb(tc.host, "1.2.3.4:443", tc.fakeIP)
		if got != tc.want {
			t.Errorf("decideWeb(%q, fake=%v) = %q, want %q", tc.host, tc.fakeIP, got, tc.want)
		}
	}
}

func TestIsFakeIP(t *testing.T) {
	if !isFakeIP(net.IPv4(198, 18, 0, 88)) {
		t.Fatal("198.18.0.88 should be Fake-IP")
	}
	if !isFakeIP(net.IPv4(198, 19, 255, 1)) {
		t.Fatal("198.19.255.1 should be Fake-IP")
	}
	if isFakeIP(net.IPv4(8, 8, 8, 8)) {
		t.Fatal("8.8.8.8 should not be Fake-IP")
	}
}

func TestTCPZeroByteReplayFallback(t *testing.T) {
	// 1. Mock "direct" target server that replies "DIRECT_OK" upon receiving "HELLO_GAME"
	directLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer directLn.Close()
	go func() {
		conn, err := directLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		if string(buf[:n]) == "HELLO_GAME" {
			_, _ = conn.Write([]byte("DIRECT_OK"))
		}
	}()

	// 2. Mock Leigod 5438 server that accepts handshake, reads client payload, and drops with 0 bytes!
	mock5438Ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mock5438Ln.Close()
	go func() {
		conn, err := mock5438Ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Drain pipelined handshake (method + auth + cmd)
		hdr := make([]byte, 64)
		_, _ = conn.Read(hdr)
		// Send Method 05 02, Auth 01 00, Cmd Reply (XOR 0x01 of 05 00 00 01 00 00 00 00 00 00)
		rep := []byte{0x05, 0x02, 0x01, 0x00, 0x04, 0x01, 0x01, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01}
		_, _ = conn.Write(rep)
		// Read first client payload byte then immediately close (0-byte server drop!)
		tmp := make([]byte, 32)
		_, _ = conn.Read(tmp)
	}()

	cfg := &coreConfig{
		mode:       "tproxy",
		upstream:   mock5438Ln.Addr().String(),
		activeNode: mock5438Ln.Addr().String(),
		user:       "USER123456",
		pass:       "PASS123456789012",
		mark:       0,
		timeout:    3 * time.Second,
		stats:      newStatsTracker(),
		routing:    newRoutingEngine(routingModeGeoIP, true, "", baseAllowOff, hostsIgnore),
	}

	// Create a local TCP pair to act as client <-> core
	pairLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pairLn.Close()

	directAddr := directLn.Addr().(*net.TCPAddr)
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		srvConn, err := pairLn.Accept()
		if err != nil {
			return
		}
		defer srvConn.Close()
		cfg.handleSmartTCP(srvConn.(*net.TCPConn), "127.0.0.1", "55555", directAddr.IP, uint16(directAddr.Port), "")
	}()

	cliConn, err := net.Dial("tcp4", pairLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()
	_ = cliConn.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = cliConn.Write([]byte("HELLO_GAME"))
	resp, err := io.ReadAll(cliConn)
	_ = cliConn.Close()
	if err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	if string(resp) != "DIRECT_OK" {
		t.Fatalf("expected DIRECT_OK via fallback, got %q", string(resp))
	}
	<-doneCh

	if !cfg.routing.isBypassCached(directAddr.String()) {
		t.Fatalf("expected %s to be cached in bypassCache after fallback success", directAddr.String())
	}
	if cfg.stats.fallbackConns.Load() != 1 {
		t.Fatalf("expected fallbackConns=1, got %d", cfg.stats.fallbackConns.Load())
	}
	if got := cfg.stats.accBytes.Load(); got != 0 {
		t.Fatalf("fallback traffic must not count as ACC bytes, got %d", got)
	}
	if got := cfg.stats.udpAccBytes.Load(); got != 0 {
		t.Fatalf("fallback traffic must not count as UDP ACC bytes, got %d", got)
	}
}

func TestNotifyOnBypass(t *testing.T) {
	directLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer directLn.Close()
	go func() {
		conn, err := directLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
	}()

	pairLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pairLn.Close()

	cfg := &coreConfig{
		mode:    "tproxy",
		timeout: 2 * time.Second,
		stats:   newStatsTracker(),
		routing: newRoutingEngine(routingModeGeoIP, false, "", baseAllowOff, hostsIgnore),
	}
	directAddr := directLn.Addr().(*net.TCPAddr)
	cfg.routing.addBypassCache(directAddr.String())

	notified := 0
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		srvConn, err := pairLn.Accept()
		if err != nil {
			return
		}
		defer srvConn.Close()
		cfg.handleSmartTCPNotify(srvConn.(*net.TCPConn), "127.0.0.1", "55555",
			directAddr.IP, uint16(directAddr.Port), "", func() { notified++ })
	}()

	cliConn, err := net.Dial("tcp4", pairLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cliConn.Write([]byte("x"))
	_ = cliConn.Close()

	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
	}
	if notified != 1 {
		t.Fatalf("expected notify exactly once, got %d", notified)
	}
}
