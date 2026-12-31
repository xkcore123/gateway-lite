package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBindingOnlyAndDirectionLimits(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1", "servers_ipv4": "all.example:3478", "tcp_servers_ipv4": "tcp.example:3478"}
	rule := section{".type": "stun", ".name": "hole", "enabled": "1", "port": "18123", "target": "none", "proto": "tcp", "lookup": "wan | ~^100[.]64[.]"}
	other := section{".type": "forward", ".name": "media", "enabled": "1", "port": "18124", "proto": "tcp", "target": "192.168.50.2", "dest": "9000", "rate_in_kib": "500", "rate_out_kib": "200"}
	cfg, err := parseSettings([]section{main, rule, other})
	if err != nil || cfg.byName["hole"]["server"] != "tcp.example:3478" {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := g.routes[ipv4]
	r.lookups["wan"] = interfaceStatus{Device: "eth1", V4: []interfaceAddress{{Address: "10.0.0.2"}, {Address: "100.64.1.8"}}}
	wan := r.ruleUplink(rule, uplink{})
	if wan.addr.String() != "100.64.1.8" {
		t.Fatal(wan)
	}
	active := map[string]observation{"hole": {mapped: netip.MustParseAddrPort("1.1.1.1:50001")}}
	batch := r.entries(wan, active)
	if strings.Count(batch, "18123") != 1 || !strings.Contains(batch, "add element inet fw4 qd_bind_tcp") || strings.Contains(batch, "none") {
		t.Fatal(batch)
	}
	for _, want := range []string{"ct direction original limit rate over 500", "ct direction reply limit rate over 200"} {
		found := false
		for _, h := range r.hooks {
			if strings.Contains(h.rule, want) {
				found = true
			}
		}
		if !found {
			t.Fatal(want)
		}
	}
	r.report(wan, active, nil, nil)
	if !r.mappings["hole"].IsValid() || len(r.history["hole"]) != 1 {
		t.Fatal(r.notes)
	}
	r.report(wan, nil, nil, nil)
	if len(r.history["hole"]) != 2 {
		t.Fatal(r.history)
	}
	rule["dest"] = "1234"
	if _, err := parseSettings([]section{main, rule}); err == nil {
		t.Fatal("ambiguous destination accepted")
	}
}

func TestIGDControlSelection(t *testing.T) {
	s := section{"upnp_url": "auto:192.168.50.1"}
	if err := s.validateLease(); err != nil {
		t.Fatal(err)
	}
	location, _ := url.Parse("http://192.168.50.1:5011/igd/description.xml")
	for _, service := range []string{"WANIPConnection:1", "WANIPConnection:2", "WANPPPConnection:1"} {
		prefix := "<root><service><serviceType>" + servicePrefix + service + "</serviceType><controlURL>"
		end := "</controlURL></service></root>"
		for _, bad := range []string{"//192.168.50.2:8000/other", "http://user@192.168.50.1/other", "file:///tmp/file", ""} {
			if _, err := s.igdControl(location, strings.NewReader(prefix+bad+end)); err == nil {
				t.Fatal(bad)
			}
		}
		got, err := s.igdControl(location, strings.NewReader(prefix+"control"+end))
		if err != nil || got["upnp_url"] != "http://192.168.50.1:5011/igd/control" || got["upnp_service"] != service || s["upnp_service"] != "" {
			t.Fatal(got, err)
		}
	}
}

func TestKernelTargetPoolAndLimits(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	rule := section{".type": "forward", ".name": "media", "enabled": "1", "proto": "tcp", "port": "18114-18115", "dest": "8100-8101",
		"target": "192.168.50.20 nas.example", "max_connections": "20", "rate_kib": "512"}
	cfg, err := parseSettings([]section{main, rule})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := g.routes[ipv4]
	wan := uplink{"eth1", netip.MustParseAddr("100.64.1.8")}
	r.pools = r.poolSnapshot(map[string][]netip.Addr{"nas.example": {
		netip.MustParseAddr("192.168.50.20"), netip.MustParseAddr("::ffff:192.168.50.21"),
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("fd00::2"),
	}})
	entries := r.entries(wan, nil)
	if strings.Count(entries, "add element inet fw4 qd_no_offload ") != 4 ||
		!strings.Contains(entries, "qd_no_offload { tcp . 100.64.1.8 . 18115 . 192.168.50.21 . 8101 }") {
		t.Fatal(entries)
	}
	if len(r.pools["media"]) != 2 || strings.Contains(entries, "nas.example") || strings.Count(entries, "add element inet fw4 qd_cap_") != 8 {
		t.Fatal(entries)
	}
	for _, want := range []string{"18114 : 192.168.50.20 . 8100", "18115 : 192.168.50.21 . 8101", "qd_pool_tcp_2", "qd_cap_media_rate_kib_512"} {
		if !strings.Contains(entries, want) {
			t.Fatalf("missing %s", want)
		}
	}
	r.report(wan, nil, nil, nil)
	keys := map[flowKey]string{}
	r.trafficKeys(keys, map[string]flowCounts{})
	if len(keys) != 4 {
		t.Fatal(keys)
	}
	r.pools = r.poolSnapshot(nil)
	if strings.Contains(r.entries(wan, nil), "192.168.50.21") {
		t.Fatal("expired DNS target retained")
	}
	r.advancedErr = errBinding
	r.report(wan, nil, nil, nil)
	if r.forwardTargets["media"].IsValid() {
		t.Fatal("unavailable rule advertised")
	}
	for k, bad := range map[string]string{"target": "192.168.50.20 1.1.1.1", "nat46": "1", "max_connections": "0", "rate_kib": "-1"} {
		old := rule[k]
		rule[k] = bad
		if _, err := parseSettings([]section{main, rule}); err == nil {
			t.Error("accepted", k, bad)
		}
		rule[k] = old
	}
}

func TestOffloadExcludesOnlyRateLimitedTuples(t *testing.T) {
	for _, family := range []string{ipv4, ipv6} {
		r := newRouteGroup(family, &settings{})
		addr, target := "100.64.1.8", "192.168.50.21"
		if family == ipv6 {
			addr, target = "2001:db8::4", "fd00::21"
		}
		wan := uplink{"eth1", netip.MustParseAddr(addr)}
		r.routes = []section{
			{".name": "normal", ".type": "forward", "proto": "tcp", "target": target, "port": "8030", "dest": "9000"},
			{".name": "count", ".type": "forward", "proto": "tcp", "target": target, "port": "8031", "dest": "9000", "max_connections": "2"},
		}
		r.prepareForwardOptions()
		if strings.Contains(r.entries(wan, nil), "no_offload") {
			t.Fatal("plain or connection-count rule changed offload")
		}
		r.routes = append(r.routes, section{".name": "media", ".type": "stun", "proto": "udp", "target": target,
			"port": "8030", "dest": "mapped", "rate_in_kib": "32", "rate_out_kib": "64"})
		r.prepareForwardOptions()
		active := map[string]observation{"media": {mapped: netip.AddrPortFrom(wan.addr, 49000)}}
		batch := r.entries(wan, active)
		key := "add element inet fw4 " + r.prefix + "no_offload"
		if strings.Count(batch, key) != 1 || !strings.Contains(batch, key+" { udp . "+addr+" . 8030 . "+target+" . 49000 }") ||
			strings.Contains(r.entries(wan, nil), key) {
			t.Fatal(batch)
		}
		dir := t.TempDir()
		if err := writeIncludes(dir, family, r.hooks); err != nil {
			t.Fatal(err)
		}
		guard, err := os.ReadFile(dir + "/fw4-" + family + "/qd_flow_offload.nft")
		if err != nil || strings.Count(string(guard), "counter return") != 1 || strings.Contains(string(guard), "ct direction") {
			t.Fatalf("invalid bidirectional exclusion: %v %s", err, guard)
		}
	}
}

func TestOffloadGuardOrderAndFallback(t *testing.T) {
	r := &routeGroup{family: ipv4, prefix: "qd_"}
	r.addOffloadHook()
	flow := "\t\tflow add @ft comment \"qingdu-flow\" # handle 42\n"
	guard := "\t\t" + r.hooks[0].rule + " # handle 39\n"
	head := "\tflowtable ft {\n\t\tflags offload\n\t}\n\tchain forward {\n\t\tmeta l4proto { tcp, udp } jump qd_flow_offload # handle 37\n\t}\n\tchain qd_flow_offload {\n"
	tail := "\t}\n"
	rules := head + guard + flow + tail
	if !r.hooksPresent(rules) || !strings.Contains(r.offloadNote(rules), "软硬件") {
		t.Fatal(r.offloadNote(rules))
	}
	software := strings.Replace(strings.Replace(rules, "flags offload", "counter", 1), "flow add", "flow offload", 1)
	if !strings.Contains(r.offloadNote(software), "软件卸载") || !strings.Contains(r.offloadNote(rules+"flow add @other"), "可能绕过") {
		t.Fatal("incorrect flowtable detection")
	}
	for _, broken := range []string{head + flow + guard + tail, head + flow + tail, head + guard + guard + flow + tail} {
		setup, err := r.installHooks(broken)
		if err != nil || r.hooksPresent(broken) || !strings.Contains(setup, "insert rule inet fw4 qd_flow_offload position 42 ") ||
			strings.Contains(setup, "handle 42") || strings.Contains(setup, "rule inet fw4 forward ") {
			t.Fatalf("unexpected guard repair: %v %s", err, setup)
		}
	}
	stock := "\tchain forward {\n\t\tmeta l4proto { tcp, udp } flow add @ft # handle 40\n\t}\n"
	for _, other := range []string{"", stock, strings.Replace(rules, "qingdu-flow", "other", 1)} {
		setup, err := r.installHooks(other)
		if err != nil || strings.Contains(setup, "rule inet fw4") || !r.hooksPresent(other) {
			t.Fatalf("changed unrecognized or disabled flowtable: %v %s", err, setup)
		}
	}
	if !strings.Contains(r.offloadNote(stock), "可能绕过") || r.offloadNote("") != "" {
		t.Fatal("stock firmware detection failed")
	}
}

func TestMissingConnectionLimitKeepsOtherForwards(t *testing.T) {
	r := newRouteGroup(ipv4, &settings{})
	r.routes = []section{
		{".name": "limited", ".type": "forward", "port": "18080", "proto": "tcp", "target": "192.168.50.20", "dest": "9000", "max_connections": "2"},
		{".name": "other", ".type": "forward", "port": "18081", "proto": "udp", "target": "192.168.50.21 192.168.50.22", "dest": "9000", "rate_kib": "512"},
	}
	r.prepareForwardOptions()
	r.connLimitMissing = true
	r.prepareForwardOptions()
	wan := uplink{"eth1", netip.MustParseAddr("100.64.1.8")}
	batch := r.entries(wan, nil)
	r.report(wan, nil, nil, nil)
	if strings.Contains(batch, "18080") || strings.Contains(batch, "max_connections") || !strings.Contains(batch, "18081") || !strings.Contains(batch, "rate_kib") {
		t.Fatal(batch)
	}
	if !strings.Contains(r.notes["limited"], "nft_connlimit") || !r.forwardTargets["other"].IsValid() {
		t.Fatal(r.notes)
	}
}

func TestUpstreamLeaseValidation(t *testing.T) {
	for _, rule := range []section{{"natpmp_gateway": "192.168.50.1"}, {"upnp_url": "http://100.64.1.1:5000/control"}, {}} {
		if err := rule.validateLease(); err != nil {
			t.Fatal(err)
		}
	}
	for _, rule := range []section{{"natpmp_gateway": "192.168.50.1", "family": "ipv6"}, {"upnp_url": "http://example.org:80/control"}, {"natpmp_gateway": "1.1.1.1"},
		{"natpmp_gateway": "192.168.50.1", "upnp_url": "http://100.64.1.1:5000/control"}} {
		if rule.validateLease() == nil {
			t.Fatal(rule)
		}
	}
}

func TestUPnPLease(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || !strings.Contains(r.Header.Get("SOAPAction"), "#AddPortMapping") || !strings.Contains(string(b), "<NewInternalPort>15111</NewInternalPort>") || !strings.Contains(string(b), "<NewLeaseDuration>180</NewLeaseDuration>") {
			t.Error("incorrect UPnP mapping request")
		}
		io.WriteString(w, "<u:AddPortMappingResponse/>")
	}))
	defer server.Close()
	rule := section{"upnp_url": server.URL + "/control", "proto": "tcp", "port": "15111"}
	port, lifetime, err := rule.upnpLease(t.Context(), uplink{"lo", netip.MustParseAddr("127.0.0.1")})
	if err != nil || port != 15111 || lifetime != 180*time.Second {
		t.Fatal(port, lifetime, err)
	}
}

func TestNATPMPLease(t *testing.T) {
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	go func() {
		var msg [12]byte
		n, client, err := sock.ReadFrom(msg[:])
		if err != nil || n != 12 || msg[1] != 1 || binary.BigEndian.Uint16(msg[4:]) != 15111 {
			return
		}
		var reply [16]byte
		reply[1] = 129
		copy(reply[8:], msg[4:])
		binary.BigEndian.PutUint16(reply[10:], 31111)
		sock.WriteTo(reply[:], client)
	}()
	rule := section{"proto": "udp", "port": "15111"}
	port, lifetime, err := rule.natPMPLease(ctx, uplink{"lo", netip.MustParseAddr("127.0.0.1")}, sock.LocalAddr().String(), 0)
	if err != nil || port != 31111 || lifetime != 180*time.Second {
		t.Fatal(port, lifetime, err)
	}
}
