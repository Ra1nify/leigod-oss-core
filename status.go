package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

type connEntry struct {
	id       string
	network  string
	srcIP    string
	srcPort  string
	dstIP    string
	dstPort  string
	host     string
	action   string // "ACC", "BYPASS", "FALLBACK"
	start    time.Time
	upload   atomic.Int64
	download atomic.Int64
}

type statsTracker struct {
	txBytes       atomic.Int64
	rxBytes       atomic.Int64
	tcpNum        atomic.Int64
	udpNum        atomic.Int64
	accConns      atomic.Int64
	bypassConns   atomic.Int64
	fallbackConns atomic.Int64
	blockConns    atomic.Int64
	accBytes      atomic.Int64 // bytes relayed through the Leigod tunnel (ACC only, excludes bypass/fallback)
	udpAccBytes   atomic.Int64 // ACC bytes carried over UDP (subset of accBytes)
	seq           atomic.Uint64

	mu    sync.RWMutex
	conns map[string]*connEntry
}

func newStatsTracker() *statsTracker {
	return &statsTracker{
		conns: make(map[string]*connEntry),
	}
}

func (s *statsTracker) addConn(network, srcIP, srcPort, dstIP, dstPort, host, action string) *connEntry {
	id := fmt.Sprintf("c-%d", s.seq.Add(1))
	if action == "" {
		action = "ACC"
	}
	e := &connEntry{
		id:      id,
		network: network,
		srcIP:   srcIP,
		srcPort: srcPort,
		dstIP:   dstIP,
		dstPort: dstPort,
		host:    host,
		action:  action,
		start:   time.Now(),
	}
	s.mu.Lock()
	s.conns[id] = e
	s.mu.Unlock()
	if network == "tcp" {
		s.tcpNum.Add(1)
	} else {
		s.udpNum.Add(1)
	}
	return e
}

func (s *statsTracker) removeConn(e *connEntry) {
	if e == nil {
		return
	}
	s.mu.Lock()
	delete(s.conns, e.id)
	s.mu.Unlock()
	if e.network == "tcp" {
		s.tcpNum.Add(-1)
	} else {
		s.udpNum.Add(-1)
	}
}

func (c *coreConfig) startStatusAPI() (*http.Server, error) {
	if c.apiAddr == "" {
		return nil, nil
	}
	mux := http.NewServeMux()

	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": version,
			"core":    "leigod-oss-core",
			"mode":    c.mode,
		})
	})

	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		relay := ""
		c.udpMu.RLock()
		if c.udpSess != nil && c.udpSess.relayAddr != nil {
			relay = c.udpSess.relayAddr.String()
		}
		c.udpMu.RUnlock()
		routingMode := routingModeGeoIP
		tcpFb := false
		lrs1Allow := 0
		lrs1Deny := 0
		bypassCacheSz := 0
		baseAllowMode := baseAllowOff
		hostsMode := hostsIgnore
		blockedRules := 0
		cdnRedirectRules := 0
		directCN := false
		fakePingPort := 0
		allowRules := 0
		if c.routing != nil {
			routingMode = c.routing.mode
			tcpFb = c.routing.tcpFallback
			lrs1Allow = c.routing.lrs1AllowCount
			lrs1Deny = c.routing.lrs1DenyCount
			bypassCacheSz = c.routing.bypassCacheSize()
			baseAllowMode = c.routing.baseAllowMode
			hostsMode = c.routing.hostsMode
			blockedRules = len(c.routing.blockedRules)
			cdnRedirectRules = c.routing.cdnRedirCount
			directCN = c.routing.directCN
			fakePingPort = c.routing.fakePingPort
			allowRules = len(c.routing.allowRules)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":            version,
			"core":               "leigod-oss-core",
			"mode":               c.mode,
			"routing_mode":       routingMode,
			"tcp_fallback":       tcpFb,
			"lrs1_allow_rules":   lrs1Allow,
			"lrs1_deny_rules":    lrs1Deny,
			"allow_rules":        allowRules,
			"base_allow_mode":    baseAllowMode,
			"hosts_mode":         hostsMode,
			"blocked_rules":      blockedRules,
			"cdn_redirect_rules": cdnRedirectRules,
			"direct_cn":          directCN,
			"fake_ping_port":     fakePingPort,
			"bypass_cache_size":  bypassCacheSz,
			"active_node":        c.getActiveNode(),
			"udp_relay":          relay,
			"tx_bytes":           c.stats.txBytes.Load(),
			"rx_bytes":           c.stats.rxBytes.Load(),
			"acc_bytes":          c.stats.accBytes.Load(),
			"udp_acc_bytes":      c.stats.udpAccBytes.Load(),
			"tcp_conns":          c.stats.tcpNum.Load(),
			"udp_sessions":       c.stats.udpNum.Load(),
			"acc_conns":          c.stats.accConns.Load(),
			"bypass_conns":       c.stats.bypassConns.Load(),
			"fallback_conns":     c.stats.fallbackConns.Load(),
			"blocked_conns":      c.stats.blockConns.Load(),
		})
	})

	mux.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		c.stats.mu.RLock()
		list := make([]map[string]any, 0, len(c.stats.conns))
		for _, e := range c.stats.conns {
			list = append(list, map[string]any{
				"id":       e.id,
				"upload":   e.upload.Load(),
				"download": e.download.Load(),
				"start":    e.start.UTC().Format(time.RFC3339),
				"chains":   []string{"leigod-oss-core", e.action},
				"metadata": map[string]any{
					"network":         e.network,
					"sourceIP":        e.srcIP,
					"sourcePort":      e.srcPort,
					"destinationIP":   e.dstIP,
					"destinationPort": e.dstPort,
					"host":            e.host,
					"action":          e.action,
				},
			})
			if len(list) >= 64 {
				break
			}
		}
		c.stats.mu.RUnlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"uploadTotal":   c.stats.txBytes.Load(),
			"downloadTotal": c.stats.rxBytes.Load(),
			"connections":   list,
		})
	})

	ln, err := net.Listen("tcp", c.apiAddr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("[API] serve error: %v", err)
		}
	}()
	log.Printf("[API] status server listening on http://%s", c.apiAddr)
	return srv, nil
}
