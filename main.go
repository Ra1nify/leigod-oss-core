package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

var version = "v2.5.5"

func runSelfTest(socks5Addr string) error {
	// 1. TCP CONNECT test to ip-api.com:80
	c, err := net.DialTimeout("tcp", socks5Addr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("tcp dial socks5: %w", err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	var mrep [2]byte
	if _, err := io.ReadFull(c, mrep[:]); err != nil || mrep[0] != 0x05 || mrep[1] != 0x00 {
		c.Close()
		return fmt.Errorf("tcp greeting failed: %v %x", err, mrep)
	}
	host := "ip-api.com"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, host...)
	req = append(req, 0x00, 80)
	_, _ = c.Write(req)
	var crep [10]byte
	if _, err := io.ReadFull(c, crep[:]); err != nil || crep[1] != 0x00 {
		c.Close()
		return fmt.Errorf("tcp connect failed: %v %x", err, crep)
	}
	_, _ = c.Write([]byte("GET /json?lang=zh-CN HTTP/1.1\r\nHost: ip-api.com\r\nConnection: close\r\n\r\n"))
	body, _ := io.ReadAll(c)
	c.Close()
	fmt.Printf("[SELFTEST TCP] %s\n", strings.TrimSpace(string(body)))

	// 2. Concurrent UDP ASSOCIATE test (2 sessions x 5 packets)
	testUDPSess := func(label string, count int) error {
		uc, err := net.DialTimeout("tcp", socks5Addr, 5*time.Second)
		if err != nil {
			return fmt.Errorf("%s ctrl dial: %w", label, err)
		}
		defer uc.Close()
		_ = uc.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = uc.Write([]byte{0x05, 0x01, 0x00})
		if _, err := io.ReadFull(uc, mrep[:]); err != nil || mrep[1] != 0x00 {
			return fmt.Errorf("%s greeting failed: %v", label, err)
		}
		_, _ = uc.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		if _, err := io.ReadFull(uc, crep[:]); err != nil || crep[1] != 0x00 {
			return fmt.Errorf("%s associate failed: %v %x", label, err, crep)
		}
		relayPort := binary.BigEndian.Uint16(crep[8:10])
		relayIP := net.IP(crep[4:8])
		udpConn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: relayIP, Port: int(relayPort)})
		if err != nil {
			return fmt.Errorf("%s dial local udp: %w", label, err)
		}
		defer udpConn.Close()
		dnsQ := []byte{
			0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x06, 'g', 'o', 'o', 'g', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
			0x00, 0x01, 0x00, 0x01,
		}
		s5udp := append([]byte{0x00, 0x00, 0x00, 0x01, 8, 8, 8, 8, 0x00, 53}, dnsQ...)
		rbuf := make([]byte, 2048)
		ok := 0
		var totalMs int64
		for i := 0; i < count; i++ {
			_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))
			t0 := time.Now()
			if _, err := udpConn.Write(s5udp); err != nil {
				return fmt.Errorf("%s probe %d write: %w", label, i, err)
			}
			n, err := udpConn.Read(rbuf)
			if err != nil {
				return fmt.Errorf("%s probe %d read: %w", label, i, err)
			}
			rtt := time.Since(t0).Milliseconds()
			if n >= 22 {
				ok++
				totalMs += rtt
			}
			if i+1 < count {
				time.Sleep(300 * time.Millisecond)
			}
		}
		avgMs := int64(0)
		if ok > 0 {
			avgMs = totalMs / int64(ok)
		}
		fmt.Printf("[SELFTEST %s] OK! %d/%d packets, avg_rtt=%dms\n", label, ok, count, avgMs)
		return nil
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errCh <- testUDPSess("UDP-1", 5) }()
	go func() { defer wg.Done(); errCh <- testUDPSess("UDP-2", 5) }()
	wg.Wait()
	close(errCh)
	for e := range errCh {
		if e != nil {
			return e
		}
	}
	return nil
}

func main() {
	var cfg coreConfig
	var spareCSV string
	var showVer bool

	flag.StringVar(&cfg.mode, "mode", "tproxy", "operating mode: tproxy (standalone core) or bridge (SOCKS5 bridge for TUN)")
	flag.StringVar(&cfg.routingMode, "routing", "smart", "routing mode: smart (SNI + lrs1 + raw game UDP), geoip (overseas all), or global")
	flag.StringVar(&cfg.rulesPath, "rules", "", "optional JSON rules file containing lrs1_blobs, custom_allow, custom_deny")
	flag.BoolVar(&cfg.tcpFallback, "tcp-fallback", true, "fallback blocked TCP connections (0-byte drop / handshake reject) to mark=0 direct/proxy")
	flag.StringVar(&cfg.baseAllowMode, "base-allow", "off", "built-in allow list: off (server LRS1 only), fallback (only when LRS1 is empty), or always")
	flag.StringVar(&cfg.hostsMode, "hosts-mode", "ignore", "LRS1 hosts= handling: ignore, bypass (direct/deny), or block (reject locally)")
	flag.StringVar(&cfg.tproxyAddr, "tproxy", "0.0.0.0:17893", "TPROXY TCP+UDP listen address (mode=tproxy)")
	flag.StringVar(&cfg.socks5Addr, "socks5", "127.0.0.1:17894", "local SOCKS5 listen address (used in bridge mode and exit-IP probe)")
	flag.StringVar(&cfg.apiAddr, "api", "127.0.0.1:19093", "local HTTP status API address (empty to disable)")
	flag.StringVar(&cfg.upstream, "upstream", "", "primary Leigod upstream host:port (e.g. 58.215.110.187:5438)")
	flag.StringVar(&spareCSV, "spare", "", "comma-separated spare Leigod nodes (ip:port,ip:port)")
	flag.StringVar(&cfg.user, "user", "", "Leigod proxy username")
	flag.StringVar(&cfg.pass, "pass", "", "Leigod proxy password")
	flag.IntVar(&cfg.mark, "mark", 0x99, "Linux SO_MARK for upstream sockets (0 to disable)")
	flag.DurationVar(&cfg.timeout, "timeout", 10*time.Second, "upstream dial/handshake timeout")
	flag.BoolVar(&cfg.verbose, "verbose", false, "enable verbose logging")
	flag.BoolVar(&cfg.selftest, "selftest", false, "run isolated TCP+UDP self-test and exit")
	flag.BoolVar(&showVer, "version", false, "print version and exit")
	flag.Parse()

	if cfg.mark < 0 {
		log.Fatalf("invalid -mark %d: must be >= 0", cfg.mark)
	}
	switch normalizeBaseAllowMode(cfg.baseAllowMode) {
	case baseAllowFallback, baseAllowAlways:
	default:
		if strings.ToLower(strings.TrimSpace(cfg.baseAllowMode)) != baseAllowOff {
			log.Fatalf("invalid -base-allow %q: want off, fallback, or always", cfg.baseAllowMode)
		}
	}
	cfg.baseAllowMode = normalizeBaseAllowMode(cfg.baseAllowMode)
	switch normalizeHostsMode(cfg.hostsMode) {
	case hostsBypass, hostsBlock:
	default:
		if strings.ToLower(strings.TrimSpace(cfg.hostsMode)) != hostsIgnore {
			log.Fatalf("invalid -hosts-mode %q: want ignore, bypass, or block", cfg.hostsMode)
		}
	}
	cfg.hostsMode = normalizeHostsMode(cfg.hostsMode)

	if showVer {
		fmt.Printf("leigod-oss-core %s\n", version)
		return
	}

	// Allow secrets to be passed via the environment instead of argv, where
	// they would be visible in `ps` output.
	if cfg.upstream == "" {
		cfg.upstream = strings.TrimSpace(os.Getenv("LEIGOD_UPSTREAM"))
	}
	if cfg.user == "" {
		cfg.user = os.Getenv("LEIGOD_USER")
	}
	if cfg.pass == "" {
		cfg.pass = os.Getenv("LEIGOD_PASS")
	}

	if cfg.upstream == "" || cfg.user == "" || cfg.pass == "" {
		log.Fatal("missing required flags: -upstream, -user, -pass")
	}
	if spareCSV != "" {
		for _, s := range strings.Split(spareCSV, ",") {
			s = strings.TrimSpace(s)
			if s != "" && s != cfg.upstream {
				cfg.spares = append(cfg.spares, s)
			}
		}
	}
	cfg.activeNode = cfg.upstream
	cfg.stats = newStatsTracker()
	cfg.routing = newRoutingEngine(cfg.routingMode, cfg.tcpFallback, cfg.rulesPath, cfg.baseAllowMode, cfg.hostsMode)

	if cfg.selftest {
		cfg.mode = "bridge"
		cfg.apiAddr = ""
		if cfg.socks5Addr == "" {
			cfg.socks5Addr = "127.0.0.1:0"
		}
		ln, err := cfg.startSocks5Server()
		if err != nil {
			log.Fatalf("[SELFTEST] start socks5 failed: %v", err)
		}
		err = runSelfTest(ln.Addr().String())
		_ = ln.Close()
		if err != nil {
			log.Fatalf("[SELFTEST FAILED] %v", err)
		}
		return
	}

	stopCh := make(chan struct{})
	var tcpLn net.Listener
	var udpLn *net.UDPConn

	if cfg.mode == "tproxy" {
		var err error
		tcpLn, udpLn, err = cfg.startTProxyServer(stopCh)
		if err != nil {
			log.Fatalf("start tproxy failed: %v", err)
		}
	}

	s5Ln, err := cfg.startSocks5Server()
	if err != nil {
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
		if udpLn != nil {
			_ = udpLn.Close()
		}
		log.Fatalf("start socks5 failed: %v", err)
	}

	apiSrv, err := cfg.startStatusAPI()
	if err != nil {
		log.Printf("[API] failed to start on %s: %v", cfg.apiAddr, err)
	}

	// Pre-warm shared UDP session in background so first game packet has 0ms handshake delay
	go func() {
		if _, _, err := cfg.getOrDialUDPSession(); err != nil && cfg.verbose {
			log.Printf("[UDP] pre-warm skipped: %v", err)
		}
	}()

	log.Printf("leigod-oss-core %s ready (mode=%s, routing=%s, tcp_fallback=%v, base_allow=%s, hosts=%s, lrs1_allow=%d, lrs1_deny=%d, upstream=%s, spares=%d, fake_ping_port=%d)",
		version, cfg.mode, cfg.routing.mode, cfg.routing.tcpFallback, cfg.routing.baseAllowMode, cfg.routing.hostsMode,
		cfg.routing.lrs1AllowCount, cfg.routing.lrs1DenyCount, cfg.upstream, len(cfg.spares), cfg.routing.fakePingPort)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	close(stopCh)
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if udpLn != nil {
		_ = udpLn.Close()
	}
	if s5Ln != nil {
		_ = s5Ln.Close()
	}
	if apiSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = apiSrv.Shutdown(ctx)
		cancel()
	}
}
