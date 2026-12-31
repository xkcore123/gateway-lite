package main

import (
	"net/netip"
	"qingdu/internal/wanprobe"
	"testing"
)

func TestAllowTXTExact(t *testing.T) {
	target := wanprobe.Target{Protocol: "tcp", Address: netip.MustParseAddrPort("1.1.1.1:8080")}
	rows := []string{"tcp://1.1.1.1:8080", "udp://1.1.1.1:8081"}
	if !matchesEndpoint(rows, target) || matchesEndpoint(rows[1:], target) || matchesEndpoint(append(rows, "tcp://1.1.1.1:8081"), target) {
		t.Fatal("ambiguous or stale target")
	}
}
