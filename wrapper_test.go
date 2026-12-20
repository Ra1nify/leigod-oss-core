package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeWrapperRules(t *testing.T, blobs []string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.json")
	payload, _ := json.Marshal(rulesFilePayload{LRS1Blobs: blobs})
	if err := os.WriteFile(path, payload, 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCDNRedirectIsBypass(t *testing.T) {
	blob := makeTestLRS1("cdnredirectdomains=community.akamai.steamstatic.com\nw=*.ea.com\n")
	re := newRoutingEngine(routingModeSmart, true, writeWrapperRules(t, []string{blob}), baseAllowOff, hostsIgnore)
	if re.cdnRedirCount != 1 {
		t.Fatalf("cdnRedirCount = %d, want 1", re.cdnRedirCount)
	}
	if got := re.decideWeb("community.akamai.steamstatic.com", "1.2.3.4:443", false); got != "bypass" {
		t.Fatalf("cdnredirect domain decision = %q, want bypass", got)
	}
	if got := re.decideWeb("portal.ea.com", "1.2.3.4:443", false); got != "acc" {
		t.Fatalf("allow domain decision = %q, want acc", got)
	}
}

func TestHostsModes(t *testing.T) {
	blob := makeTestLRS1("hosts=www.example.com:127.0.0.1\nw=www.example.com\n")
	path := writeWrapperRules(t, []string{blob})

	reIgnore := newRoutingEngine(routingModeSmart, true, path, baseAllowOff, hostsIgnore)
	if reIgnore.hostsCount != 1 {
		t.Fatalf("hostsCount = %d, want 1", reIgnore.hostsCount)
	}
	if got := reIgnore.decideWeb("www.example.com", "1.2.3.4:443", false); got != "acc" {
		t.Fatalf("hosts ignore decision = %q, want acc", got)
	}

	reBypass := newRoutingEngine(routingModeSmart, true, path, baseAllowOff, hostsBypass)
	if got := reBypass.decideWeb("www.example.com", "1.2.3.4:443", false); got != "bypass" {
		t.Fatalf("hosts bypass decision = %q, want bypass", got)
	}

	reBlock := newRoutingEngine(routingModeSmart, true, path, baseAllowOff, hostsBlock)
	if got := reBlock.decideWeb("www.example.com", "1.2.3.4:443", false); got != "block" {
		t.Fatalf("hosts block decision = %q, want block", got)
	}
	if !reBlock.isBlockedHost("www.example.com") {
		t.Fatal("isBlockedHost should be true in block mode")
	}
	// Custom allow still wins over hosts block.
	reCustom := newRoutingEngine(routingModeSmart, true, path, baseAllowOff, hostsBlock)
	reCustom.customAllow = compileListForTest("www.example.com")
	if got := reCustom.decideWeb("www.example.com", "1.2.3.4:443", false); got != "acc" {
		t.Fatalf("custom allow should win over block, got %q", got)
	}
}

func compileListForTest(items ...string) []domainPattern {
	var out []domainPattern
	for _, raw := range items {
		if p, ok := compileDomainPattern(raw); ok {
			out = append(out, p)
		}
	}
	return out
}

func TestBaseAllowModes(t *testing.T) {
	blob := makeTestLRS1("w=portal.battlefield.com\n")
	path := writeWrapperRules(t, []string{blob})

	reOff := newRoutingEngine(routingModeSmart, true, path, baseAllowOff, hostsIgnore)
	if got := reOff.decideWeb("sg-hyp-api.hoyoverse.com", "1.2.3.4:443", false); got != "bypass" {
		t.Fatalf("base off: hoyoverse = %q, want bypass", got)
	}
	if got := reOff.decideWeb("portal.battlefield.com", "1.2.3.4:443", false); got != "acc" {
		t.Fatalf("base off: portal = %q, want acc", got)
	}

	reFallbackWithLRS1 := newRoutingEngine(routingModeSmart, true, path, baseAllowFallback, hostsIgnore)
	if got := reFallbackWithLRS1.decideWeb("sg-hyp-api.hoyoverse.com", "1.2.3.4:443", false); got != "bypass" {
		t.Fatalf("fallback with LRS1: hoyoverse = %q, want bypass", got)
	}

	reFallbackEmpty := newRoutingEngine(routingModeSmart, true, "", baseAllowFallback, hostsIgnore)
	if got := reFallbackEmpty.decideWeb("sg-hyp-api.hoyoverse.com", "1.2.3.4:443", false); got != "acc" {
		t.Fatalf("fallback empty: hoyoverse = %q, want acc", got)
	}

	reAlways := newRoutingEngine(routingModeSmart, true, path, baseAllowAlways, hostsIgnore)
	if got := reAlways.decideWeb("sg-hyp-api.hoyoverse.com", "1.2.3.4:443", false); got != "acc" {
		t.Fatalf("always: hoyoverse = %q, want acc", got)
	}
}

func TestDirectAndFakePingParsed(t *testing.T) {
	blob := makeTestLRS1("direct=direct/0:cn\nfakepingport=5335\nw=*.ea.com\n")
	re := newRoutingEngine(routingModeSmart, true, writeWrapperRules(t, []string{blob}), baseAllowOff, hostsIgnore)
	if !re.directCN || re.directRaw != "direct/0:cn" {
		t.Fatalf("direct parse: cn=%v raw=%q", re.directCN, re.directRaw)
	}
	if re.fakePingPort != 5335 {
		t.Fatalf("fakePingPort = %d, want 5335", re.fakePingPort)
	}
}
