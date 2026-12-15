package main

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	routingModeSmart  = "smart"
	routingModeGeoIP  = "geoip"
	routingModeGlobal = "global"

	bypassCacheTTL     = 15 * time.Minute
	bypassCacheMaxSize = 2048
	dnsCacheTTL        = 5 * time.Minute
	maxFirstChunkSize  = 4096
)

// Curated base game platform auth/lobby/matchmaking/anti-cheat domains.
// Merged with live per-game lrs1 rules from Leigod /client/startacc.
var baseGameAllowDomains = []string{
	// EA / DICE / Battlefield / Apex
	"*.ea.com", "*.dice.se", "*.origin.com", "*.battlefield.com",
	"*.eaanticheat.ac.ea.com", "*.play4free.com", "*.arcsivr.com",
	"*.respawn.com", "eaaccounts.akamaized.net", "eaassets-a.akamaihd.net",
	// Steam / Valve
	"*.steampowered.com", "steamcommunity.com", "*.steamcommunity.com",
	"steamstore-a.*", "steamcommunity-a.*", "*.steamserver.net",
	"*.steamgames.com", "*.valvesoftware.com",
	// Riot / Valorant / LoL
	"*.riotgames.com", "*.pvp.net", "*.riotcdn.net", "*.leagueoflegends.com",
	"*.playvalorant.com", "*.rgpub.io",
	// Blizzard / Battle.net / Activision / COD
	"*.battle.net", "*.blizzard.com", "*.activision.com", "*.callofduty.com",
	"*.demonware.net",
	// Epic / Anti-Cheat
	"*.epicgames.com", "*.epicgames.dev", "*.easyanticheat.net",
	"*.battleye.com", "*.unrealengine.com",
	// Ubisoft / Rockstar / Take-Two / 2K / Bungie
	"*.ubisoft.com", "*.ubi.com", "*.rockstargames.com", "*.take2games.com",
	"*.2k.com", "*.bungie.net", "*.bungie.com",
	// Console Platforms (Xbox / PlayStation / Nintendo)
	"*.xboxlive.com", "*.xbox.com", "login.live.com",
	"*.playstation.net", "*.playstation.com", "my.account.sony.com",
	"*.nintendo.net", "*.nintendo.com", "*.nintendowifi.net",
	// Popular PC Online Games (PUBG / Tarkov / VRChat / Hoyoverse / Warframe / Wargaming / Gaijin / Krafton)
	"*.playbattlegrounds.com", "*.krafton.com", "*.pubg.com",
	"*.escapefromtarkov.com", "*.battlestategames.com",
	"*.vrchat.cloud", "*.vrchat.com",
	"*.hoyoverse.com", "*.mihoyo.com", "*.starrails.com",
	"*.warframe.com", "*.wargaming.net", "*.gaijin.net", "*.warthunder.com",
	"*.nexon.com", "*.nexon.net", "*.square-enix.com", "*.capcom.com",
	"*.bandainamcoent.eu", "*.fromsoftware.jp", "*.sega.com",
	"*.facepunch.com", "*.bhvrdbd.com", "*.behaviordigital.com",
	"*.embark-studios.com", "*.Embark.net", "*.thefinals.com",
	"*.supercell.com", "*.garena.com", "*.discord.gg",
}

// Curated base CDN download denylist so large game updates bypass the accelerator.
var baseCDNDownloadDenyDomains = []string{
	"*.steamcontent.com",
	"steamcdn-a.akamaihd.net",
	"client-update.akamai.steamstatic.com",
	"cdn.cloudflare.steamstatic.com",
	"st.dl.pinyuncloud.com",
	"dl.steam.clngaa.com",
	"st.dl.eccdnx.com",
	"media.st.dl.eccdnx.com",
	"steampipe.akamaized.net",
	"steampipe-kr.akamaized.net",
	"steampipe-partner.akamaized.net",
	"ssl-lvlt.cdn.ea.com",
	"download.eac-cdn.com",
	"download-alt.easyanticheat.net",
	"cdn*.epicgames.com",
	"download*.epicgames.com",
	"*.download.epicgames.com",
	"fastly-download.epicgames.com",
	"egs-download-manager.store.on.epicgames.com",
}

// Exit-IP probe hosts that must always traverse Leigod 5438 when queried via local SOCKS5.
var probeAlwaysAccHosts = map[string]bool{
	"ipwho.is":   true,
	"ip-api.com": true,
}

type domainPattern struct {
	raw        string
	exact      string
	suffix     string // leading dot e.g. ".ea.com"
	isWildcard bool
}

func compileDomainPattern(raw string) (domainPattern, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, ':'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.Trim(s, ".")
	if s == "" || len(s) > 253 {
		return domainPattern{}, false
	}
	// Strip pure-wildcard or invalid patterns
	if s == "*" {
		return domainPattern{}, false
	}
	if strings.HasPrefix(s, "*.") && !strings.Contains(s[2:], "*") {
		base := s[2:]
		return domainPattern{raw: s, exact: base, suffix: "." + base}, true
	}
	if strings.Contains(s, "*") {
		return domainPattern{raw: s, isWildcard: true}, true
	}
	return domainPattern{raw: s, exact: s, suffix: "." + s}, true
}

func (p domainPattern) match(host string) bool {
	if p.isWildcard {
		return matchGlob(p.raw, host)
	}
	return host == p.exact || strings.HasSuffix(host, p.suffix)
}

func matchGlob(pattern, s string) bool {
	px, sx := 0, 0
	starIdx, matchIdx := -1, 0
	for sx < len(s) {
		if px < len(pattern) && (pattern[px] == '?' || pattern[px] == s[sx]) {
			px++
			sx++
		} else if px < len(pattern) && pattern[px] == '*' {
			starIdx = px
			matchIdx = sx
			px++
		} else if starIdx != -1 {
			px = starIdx + 1
			matchIdx++
			sx = matchIdx
		} else {
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}

type rulesFilePayload struct {
	LRS1Blobs   []string `json:"lrs1_blobs"`
	CustomAllow []string `json:"custom_allow"`
	CustomDeny  []string `json:"custom_deny"`
}

type dnsCacheEntry struct {
	ip  net.IP
	exp time.Time
}

type routingEngine struct {
	mode        string
	tcpFallback bool

	customAllow []domainPattern
	customDeny  []domainPattern
	denyRules   []domainPattern
	allowRules  []domainPattern

	lrs1AllowCount int
	lrs1DenyCount  int

	bypassMu    sync.RWMutex
	bypassCache map[string]time.Time

	dnsMu    sync.RWMutex
	dnsCache map[string]dnsCacheEntry
}

func newRoutingEngine(mode string, tcpFallback bool, rulesPath string) *routingEngine {
	m := strings.ToLower(strings.TrimSpace(mode))
	switch m {
	case routingModeSmart, routingModeGeoIP, routingModeGlobal:
	default:
		m = routingModeGeoIP
	}
	re := &routingEngine{
		mode:        m,
		tcpFallback: tcpFallback,
		bypassCache: make(map[string]time.Time),
		dnsCache:    make(map[string]dnsCacheEntry),
	}

	seenAllow := make(map[string]bool)
	seenDeny := make(map[string]bool)

	addTo := func(dst *[]domainPattern, seen map[string]bool, items []string) int {
		added := 0
		for _, raw := range items {
			p, ok := compileDomainPattern(raw)
			if !ok {
				continue
			}
			if seen != nil {
				if seen[p.raw] {
					continue
				}
				seen[p.raw] = true
			}
			*dst = append(*dst, p)
			added++
		}
		return added
	}

	addTo(&re.allowRules, seenAllow, baseGameAllowDomains)
	addTo(&re.denyRules, seenDeny, baseCDNDownloadDenyDomains)

	if rulesPath != "" {
		if err := re.loadRulesFile(rulesPath, seenAllow, seenDeny, addTo); err != nil {
			log.Printf("[ROUTING] load rules %s warning: %v", rulesPath, err)
		}
	}

	return re
}

func parseLRS1Blob(blob string) (allow []string, deny []string, err error) {
	blob = strings.TrimSpace(blob)
	if blob == "" {
		return nil, nil, nil
	}
	var text string
	if strings.HasPrefix(blob, "lrs1") {
		raw, decErr := base64.StdEncoding.DecodeString(blob[4:])
		if decErr != nil {
			return nil, nil, decErr
		}
		zr, zErr := zlib.NewReader(bytes.NewReader(raw))
		if zErr != nil {
			return nil, nil, zErr
		}
		out, rErr := io.ReadAll(io.LimitReader(zr, 2*1024*1024))
		_ = zr.Close()
		if rErr != nil {
			return nil, nil, rErr
		}
		text = string(out)
	} else {
		text = blob
	}

	splitDomains := func(val string) []string {
		val = strings.ReplaceAll(val, ";", ",")
		parts := strings.Split(val, ",")
		res := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				res = append(res, p)
			}
		}
		return res
	}

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lc := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lc, "w="):
			allow = append(allow, splitDomains(line[2:])...)
		case strings.HasPrefix(lc, "sublinedomain="):
			allow = append(allow, splitDomains(line[len("sublinedomain="):])...)
		case strings.HasPrefix(lc, "b="):
			deny = append(deny, splitDomains(line[2:])...)
		}
	}
	return allow, deny, nil
}

func (re *routingEngine) loadRulesFile(path string, seenAllow, seenDeny map[string]bool, addTo func(*[]domainPattern, map[string]bool, []string) int) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var payload rulesFilePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return err
	}
	for _, blob := range payload.LRS1Blobs {
		a, d, pErr := parseLRS1Blob(blob)
		if pErr != nil {
			continue
		}
		re.lrs1AllowCount += addTo(&re.allowRules, seenAllow, a)
		re.lrs1DenyCount += addTo(&re.denyRules, seenDeny, d)
	}
	addTo(&re.customAllow, nil, payload.CustomAllow)
	addTo(&re.customDeny, nil, payload.CustomDeny)
	return nil
}

func isFakeIP(ip net.IP) bool {
	ip4 := ip.To4()
	return ip4 != nil && ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)
}

func matchAny(list []domainPattern, host string) bool {
	for _, p := range list {
		if p.match(host) {
			return true
		}
	}
	return false
}

func (re *routingEngine) isBypassCached(key string) bool {
	if key == "" {
		return false
	}
	re.bypassMu.RLock()
	exp, ok := re.bypassCache[key]
	re.bypassMu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		re.bypassMu.Lock()
		delete(re.bypassCache, key)
		re.bypassMu.Unlock()
		return false
	}
	return true
}

func (re *routingEngine) addBypassCache(keys ...string) {
	exp := time.Now().Add(bypassCacheTTL)
	re.bypassMu.Lock()
	defer re.bypassMu.Unlock()
	if len(re.bypassCache) >= bypassCacheMaxSize {
		now := time.Now()
		for k, v := range re.bypassCache {
			if now.After(v) {
				delete(re.bypassCache, k)
			}
		}
		if len(re.bypassCache) >= bypassCacheMaxSize {
			for k := range re.bypassCache {
				delete(re.bypassCache, k)
				break
			}
		}
	}
	for _, k := range keys {
		if k != "" {
			re.bypassCache[k] = exp
		}
	}
}

func (re *routingEngine) bypassCacheSize() int {
	re.bypassMu.RLock()
	n := len(re.bypassCache)
	re.bypassMu.RUnlock()
	return n
}

// decideWeb evaluates a TCP 80/443 connection in Smart mode.
// Returns "acc" or "bypass".
func (re *routingEngine) decideWeb(host, dstKey string, fakeIP bool) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h != "" && probeAlwaysAccHosts[h] {
		return "acc"
	}
	// User custom rules always take highest precedence
	if h != "" {
		if matchAny(re.customAllow, h) {
			return "acc"
		}
		if matchAny(re.customDeny, h) {
			return "bypass"
		}
	}
	if re.isBypassCached(dstKey) || (h != "" && re.isBypassCached("sni:"+h)) {
		return "bypass"
	}
	if re.mode != routingModeSmart {
		if fakeIP {
			return "bypass"
		}
		return "acc"
	}
	// Smart mode on port 80/443:
	if h == "" {
		if fakeIP {
			return "bypass"
		}
		return "acc"
	}
	if matchAny(re.denyRules, h) {
		return "bypass"
	}
	if matchAny(re.allowRules, h) {
		return "acc"
	}
	return "bypass"
}

// peekHost extracts TLS ClientHello SNI or HTTP/1.x Host header from the first TCP chunk.
func peekHost(data []byte) string {
	if sni := parseTLSSNI(data); sni != "" {
		return sni
	}
	return parseHTTPHost(data)
}

func parseTLSSNI(data []byte) string {
	// TLS Record Header: 5 bytes; type 0x16 (Handshake), version 0x03 0x00..0x04
	if len(data) < 43 || data[0] != 0x16 || data[1] != 0x03 {
		return ""
	}
	// Handshake Header: type 0x01 (ClientHello)
	if data[5] != 0x01 {
		return ""
	}
	pos := 9 // 5 (record) + 4 (handshake hdr)
	pos += 2 // client version
	pos += 32 // random
	if pos >= len(data) {
		return ""
	}
	// Session ID
	sidLen := int(data[pos])
	pos += 1 + sidLen
	if pos+2 > len(data) {
		return ""
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(data) {
		return ""
	}
	// Compression Methods
	cmLen := int(data[pos])
	pos += 1 + cmLen
	if pos+2 > len(data) {
		return ""
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(data) {
		extEnd = len(data)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name
			listLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			sp := pos + 2
			sEnd := sp + listLen
			if sEnd > pos+extLen {
				sEnd = pos + extLen
			}
			for sp+3 <= sEnd {
				nameType := data[sp]
				nameLen := int(binary.BigEndian.Uint16(data[sp+1 : sp+3]))
				sp += 3
				if sp+nameLen > sEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 && nameLen <= 253 {
					return strings.ToLower(string(data[sp : sp+nameLen]))
				}
				sp += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

func parseHTTPHost(data []byte) string {
	if len(data) < 16 {
		return ""
	}
	// Fast prefix check for HTTP/1.x methods
	isHTTP := bytes.HasPrefix(data, []byte("GET ")) ||
		bytes.HasPrefix(data, []byte("POST ")) ||
		bytes.HasPrefix(data, []byte("HEAD ")) ||
		bytes.HasPrefix(data, []byte("PUT ")) ||
		bytes.HasPrefix(data, []byte("DELETE ")) ||
		bytes.HasPrefix(data, []byte("OPTIONS ")) ||
		bytes.HasPrefix(data, []byte("PATCH ")) ||
		bytes.HasPrefix(data, []byte("CONNECT "))
	if !isHTTP {
		return ""
	}
	headerEnd := bytes.Index(data, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		headerEnd = len(data)
	}
	lines := bytes.Split(data[:headerEnd], []byte("\r\n"))
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		if len(line) > 5 && bytes.EqualFold(line[:5], []byte("host:")) {
			h := strings.TrimSpace(string(line[5:]))
			if idx := strings.IndexByte(h, ':'); idx >= 0 {
				h = h[:idx]
			}
			return strings.ToLower(strings.TrimSpace(h))
		}
	}
	return ""
}

// dialDirectTCP dials origDst WITHOUT SO_MARK (mark = 0) so on OpenWrt with Nikki/Mihomo
// the kernel routes it through nat_output -> proxy, or WAN direct if no proxy exists.
func (c *coreConfig) dialDirectTCP(addr string) (*net.TCPConn, error) {
	d := &net.Dialer{
		Timeout: c.timeout,
	}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	tc := conn.(*net.TCPConn)
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
	return tc, nil
}

// resolveIPv4Via5438 resolves a hostname to a real IPv4 address using TCP DNS (8.8.8.8:53)
// inside the Leigod 5438 tunnel so Fake-IP destinations get region-matched real IPs.
func (c *coreConfig) resolveIPv4Via5438(host string) (net.IP, error) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return nil, errors.New("empty host")
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4, nil
		}
		return nil, errors.New("non-ipv4 literal")
	}

	c.routing.dnsMu.RLock()
	ent, ok := c.routing.dnsCache[h]
	c.routing.dnsMu.RUnlock()
	if ok && time.Now().Before(ent.exp) && ent.ip != nil {
		return ent.ip, nil
	}

	dnsServers := [][]byte{{8, 8, 8, 8}, {1, 1, 1, 1}}
	query := buildDNSQueryA(h)
	var lastErr error
	for _, srv := range dnsServers {
		up, _, _, _, err := c.handshakeLeigod(0x01, 0x01, srv, 53)
		if err != nil {
			lastErr = err
			continue
		}
		_ = up.SetDeadline(time.Now().Add(3 * time.Second))
		// TCP DNS frame = 2-byte length + DNS query, client->server is XOR 0x01
		frame := make([]byte, 2+len(query))
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
		copy(frame[2:], query)
		xor01(frame)
		if _, err := up.Write(frame); err != nil {
			_ = up.Close()
			lastErr = err
			continue
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(up, lenBuf[:]); err != nil {
			_ = up.Close()
			lastErr = err
			continue
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > 4096 {
			_ = up.Close()
			lastErr = fmt.Errorf("bad dns resp len %d", respLen)
			continue
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(up, resp); err != nil {
			_ = up.Close()
			lastErr = err
			continue
		}
		_ = up.Close()

		ip4 := parseDNSRespA(resp)
		if ip4 != nil && !isFakeIP(ip4) {
			c.routing.dnsMu.Lock()
			if len(c.routing.dnsCache) > 2048 {
				c.routing.dnsCache = make(map[string]dnsCacheEntry)
			}
			c.routing.dnsCache[h] = dnsCacheEntry{ip: ip4, exp: time.Now().Add(dnsCacheTTL)}
			c.routing.dnsMu.Unlock()
			return ip4, nil
		}
		lastErr = errors.New("no A record in dns reply")
	}
	return nil, lastErr
}

func buildDNSQueryA(host string) []byte {
	buf := make([]byte, 0, 64)
	buf = append(buf, 0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(strings.Trim(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0x00, 0x00, 0x01, 0x00, 0x01)
	return buf
}

func parseDNSRespA(resp []byte) net.IP {
	if len(resp) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	pos := 12
	skipName := func(p int) int {
		for p < len(resp) {
			l := int(resp[p])
			if l == 0 {
				return p + 1
			}
			if (l & 0xc0) == 0xc0 {
				return p + 2
			}
			p += 1 + l
		}
		return len(resp)
	}
	for i := 0; i < qd; i++ {
		pos = skipName(pos)
		pos += 4
	}
	for i := 0; i < an && pos < len(resp); i++ {
		pos = skipName(pos)
		if pos+10 > len(resp) {
			break
		}
		rtype := binary.BigEndian.Uint16(resp[pos : pos+2])
		rclass := binary.BigEndian.Uint16(resp[pos+2 : pos+4])
		rdlen := int(binary.BigEndian.Uint16(resp[pos+8 : pos+10]))
		pos += 10
		if pos+rdlen > len(resp) {
			break
		}
		if rtype == 1 && rclass == 1 && rdlen == 4 {
			ip := make(net.IP, 4)
			copy(ip, resp[pos:pos+4])
			return ip
		}
		pos += rdlen
	}
	return nil
}

// relayPlainDirect relays bidirectionally in plaintext over a mark=0 direct/Nikki connection.
func (c *coreConfig) relayPlainDirect(client, direct *net.TCPConn, ce *connEntry) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		c.copyPlainCounted(direct, client, &ce.upload)
		_ = direct.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		c.copyPlainCounted(client, direct, &ce.download)
		_ = client.CloseWrite()
	}()
	wg.Wait()
}

// relayLeigodTCP relays bidirectionally over a Leigod 5438 TCP connection (client->up XOR 0x01, up->client plain).
func (c *coreConfig) relayLeigodTCP(client, up *net.TCPConn, ce *connEntry) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		c.copyXOR01Counted(up, client, &ce.upload)
		_ = up.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		c.copyPlainCounted(client, up, &ce.download)
		_ = client.CloseWrite()
	}()
	wg.Wait()
}

// tryFallbackDirect replays firstChunk over a mark=0 direct/Nikki connection when 5438 rejects or drops at 0 bytes.
func (c *coreConfig) tryFallbackDirect(client *net.TCPConn, origDstStr, srcIP, srcPort, dstIP string, origPort uint16, host string, firstChunk []byte) {
	direct, err := c.dialDirectTCP(origDstStr)
	if err != nil {
		if c.verbose {
			log.Printf("[FALLBACK] direct dial %s (%s) failed: %v", origDstStr, host, err)
		}
		return
	}
	defer direct.Close()

	ce := c.stats.addConn("tcp", srcIP, srcPort, dstIP, strconv.Itoa(int(origPort)), host, "FALLBACK")
	defer c.stats.removeConn(ce)
	c.stats.fallbackConns.Add(1)

	if len(firstChunk) > 0 {
		if wn, werr := direct.Write(firstChunk); werr != nil {
			return
		} else {
			ce.upload.Add(int64(wn))
			c.stats.txBytes.Add(int64(wn))
		}
		// Read first response byte to confirm fallback works before caching
		rbuf := make([]byte, 16*1024)
		_ = direct.SetReadDeadline(time.Now().Add(4 * time.Second))
		rn, rerr := direct.Read(rbuf)
		_ = direct.SetReadDeadline(time.Time{})
		if rn > 0 {
			if host != "" {
				c.routing.addBypassCache(origDstStr, "sni:"+host)
			} else {
				c.routing.addBypassCache(origDstStr)
			}
			if _, cwErr := client.Write(rbuf[:rn]); cwErr != nil {
				return
			}
			ce.download.Add(int64(rn))
			c.stats.rxBytes.Add(int64(rn))
		}
		if rerr != nil {
			return
		}
	}
	if c.verbose {
		log.Printf("[FALLBACK] rescued %s (%s) via mark=0 direct/proxy", origDstStr, host)
	}
	c.relayPlainDirect(client, direct, ce)
}

// handleSmartTCP executes Smart SNI routing, Fake-IP resolution, and TCP zero-byte-reply replay fallback.
func (c *coreConfig) handleSmartTCP(client *net.TCPConn, srcIP, srcPort string, origIP net.IP, origPort uint16, knownHost string) {
	dstIPStr := origIP.String()
	origDstStr := net.JoinHostPort(dstIPStr, strconv.Itoa(int(origPort)))
	fakeIP := isFakeIP(origIP)
	isWebPort := (origPort == 80 || origPort == 443)

	// 1. Non-web port Fake-IP or cached bypass -> immediate mark=0 bypass
	if !isWebPort {
		if fakeIP || c.routing.isBypassCached(origDstStr) {
			direct, err := c.dialDirectTCP(origDstStr)
			if err != nil {
				return
			}
			defer direct.Close()
			ce := c.stats.addConn("tcp", srcIP, srcPort, dstIPStr, strconv.Itoa(int(origPort)), knownHost, "BYPASS")
			defer c.stats.removeConn(ce)
			c.stats.bypassConns.Add(1)
			c.relayPlainDirect(client, direct, ce)
			return
		}
	}

	// 2. Peek first client chunk on web ports (1.5s deadline) or brief 50ms peek on non-web ports when fallback is enabled
	var firstChunk []byte
	host := strings.ToLower(strings.TrimSpace(knownHost))
	if isWebPort && (c.routing.mode == routingModeSmart || c.routing.tcpFallback || fakeIP) {
		buf := make([]byte, maxFirstChunkSize)
		_ = client.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		n, err := client.Read(buf)
		_ = client.SetReadDeadline(time.Time{})
		if n > 0 {
			firstChunk = buf[:n]
			if sniffed := peekHost(firstChunk); sniffed != "" {
				host = sniffed
			}
		} else if err != nil {
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				return
			}
		}
	} else if !isWebPort && c.routing.tcpFallback {
		buf := make([]byte, maxFirstChunkSize)
		_ = client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, err := client.Read(buf)
		_ = client.SetReadDeadline(time.Time{})
		if n > 0 {
			firstChunk = buf[:n]
			if sniffed := peekHost(firstChunk); sniffed != "" {
				host = sniffed
			}
		} else if err != nil {
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				return
			}
		}
	}

	// 3. Evaluate Smart Web Routing on 80/443
	if isWebPort {
		decision := c.routing.decideWeb(host, origDstStr, fakeIP)
		if decision == "bypass" {
			direct, err := c.dialDirectTCP(origDstStr)
			if err != nil {
				if c.verbose {
					log.Printf("[BYPASS] direct dial %s (%s) failed: %v", origDstStr, host, err)
				}
				return
			}
			defer direct.Close()
			ce := c.stats.addConn("tcp", srcIP, srcPort, dstIPStr, strconv.Itoa(int(origPort)), host, "BYPASS")
			defer c.stats.removeConn(ce)
			c.stats.bypassConns.Add(1)
			if len(firstChunk) > 0 {
				if wn, werr := direct.Write(firstChunk); werr != nil {
					return
				} else {
					ce.upload.Add(int64(wn))
					c.stats.txBytes.Add(int64(wn))
				}
			}
			c.relayPlainDirect(client, direct, ce)
			return
		}
	}

	// 4. Resolve target IP for Leigod 5438 (if destination is Nikki Fake-IP, resolve via 5438 TCP DNS!)
	targetIP := origIP
	if fakeIP {
		if host != "" {
			if realIP, rErr := c.resolveIPv4Via5438(host); rErr == nil && realIP != nil {
				targetIP = realIP
			} else if c.routing.tcpFallback {
				c.tryFallbackDirect(client, origDstStr, srcIP, srcPort, dstIPStr, origPort, host, firstChunk)
				return
			} else {
				return
			}
		} else {
			// Fake-IP with no SNI cannot be routed by 5438
			c.tryFallbackDirect(client, origDstStr, srcIP, srcPort, dstIPStr, origPort, host, firstChunk)
			return
		}
	}

	ip4 := targetIP.To4()
	var atyp byte = 0x01
	var addr []byte
	if ip4 != nil {
		addr = ip4
	} else {
		atyp = 0x04
		addr = targetIP.To16()
	}

	// 5. Dial Leigod 5438
	up, _, _, _, err := c.handshakeLeigod(0x01, atyp, addr, origPort)
	if err != nil {
		if c.verbose {
			log.Printf("[ACC-TCP] %s (%s) handshake failed: %v", origDstStr, host, err)
		}
		if c.routing.tcpFallback {
			c.tryFallbackDirect(client, origDstStr, srcIP, srcPort, dstIPStr, origPort, host, firstChunk)
		}
		return
	}

	// 6. Send buffered firstChunk and check for immediate zero-byte rejection (EOF/RST)
	if len(firstChunk) > 0 {
		enc := make([]byte, len(firstChunk))
		copy(enc, firstChunk)
		xor01(enc)
		tSend := time.Now()
		if _, werr := up.Write(enc); werr != nil {
			_ = up.Close()
			if c.routing.tcpFallback {
				c.tryFallbackDirect(client, origDstStr, srcIP, srcPort, dstIPStr, origPort, host, firstChunk)
			}
			return
		}

		// Wait for first response byte from 5438 before committing the connection
		if c.routing.tcpFallback {
			rbuf := make([]byte, 16*1024)
			rn, rerr := up.Read(rbuf)
			if rn == 0 && rerr != nil && time.Since(tSend) < 2*time.Second {
				// Server closed/reset with 0 bytes returned -> seamless fallback to mark=0!
				_ = up.Close()
				if c.verbose {
					log.Printf("[FALLBACK] 5438 zero-byte drop on %s (%s) in %dms -> retrying mark=0",
						origDstStr, host, time.Since(tSend).Milliseconds())
				}
				c.tryFallbackDirect(client, origDstStr, srcIP, srcPort, dstIPStr, origPort, host, firstChunk)
				return
			}
			ce := c.stats.addConn("tcp", srcIP, srcPort, targetIP.String(), strconv.Itoa(int(origPort)), host, "ACC")
			defer c.stats.removeConn(ce)
			defer up.Close()
			c.stats.accConns.Add(1)
			ce.upload.Add(int64(len(firstChunk)))
			c.stats.txBytes.Add(int64(len(firstChunk)))
			if rn > 0 {
				if _, cwErr := client.Write(rbuf[:rn]); cwErr != nil {
					return
				}
				ce.download.Add(int64(rn))
				c.stats.rxBytes.Add(int64(rn))
			}
			if rerr != nil {
				return
			}
			c.relayLeigodTCP(client, up, ce)
			return
		}

		ce := c.stats.addConn("tcp", srcIP, srcPort, targetIP.String(), strconv.Itoa(int(origPort)), host, "ACC")
		defer c.stats.removeConn(ce)
		defer up.Close()
		c.stats.accConns.Add(1)
		ce.upload.Add(int64(len(firstChunk)))
		c.stats.txBytes.Add(int64(len(firstChunk)))
		c.relayLeigodTCP(client, up, ce)
		return
	}

	// No firstChunk (server-speaks-first protocol)
	ce := c.stats.addConn("tcp", srcIP, srcPort, targetIP.String(), strconv.Itoa(int(origPort)), host, "ACC")
	defer c.stats.removeConn(ce)
	defer up.Close()
	c.stats.accConns.Add(1)
	c.relayLeigodTCP(client, up, ce)
}
