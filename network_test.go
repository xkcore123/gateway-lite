package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSTUNPoolAndOverrides(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1", "servers_ipv4": "one.example:3478 two.example:3478"}
	rule := section{".name": "pool", ".type": "stun", "enabled": "1", "proto": "tcp", "port": "15600", "dest": "8080", "target": "local"}
	job := section{".name": "on_change", ".type": "job", "enabled": "1", "action": "script", "script": "sample", "schedule": "@stun", "mapping": "pool"}
	parse := func() (*settings, error) { return parseSettings([]section{main, rule, job}) }
	cfg, err := parse()
	if err != nil || cfg.byName["pool"]["server"] != main["servers_ipv4"] || rule["server"] != "" {
		t.Fatal(err)
	}
	rule["server"] = "custom.example:3478"
	cfg, err = parse()
	if err != nil || cfg.byName["pool"]["server"] != rule["server"] {
		t.Fatal(err)
	}
	for key, bad := range map[string]string{"attempts": "9", "timeout": "0", "retry_interval": "61"} {
		rule[key] = bad
		if _, err := parse(); err == nil {
			t.Fatal(key)
		}
		delete(rule, key)
	}
	job["mapping"] = "missing"
	if _, err := parse(); err == nil {
		t.Fatal("missing script source accepted")
	}
}

func TestSTUNRuleUplink(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	rule := section{".name": "pinned", ".type": "stun", "enabled": "1", "lookup": "backup | 100.64.1.3", "proto": "tcp", "port": "15600", "server": "stun.example:3478", "dest": "8080", "target": "local"}
	cfg, err := parseSettings([]section{main, rule})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := g.routes[ipv4]
	r.lookups["backup"] = interfaceStatus{Device: "eth2", V4: []interfaceAddress{{Address: "100.64.1.2"}, {Address: "100.64.1.3"}}}
	active := map[string]observation{}
	initial := r.entries(uplink{}, active)
	if !strings.Contains(initial, `qd_bind_tcp { "eth2" . 100.64.1.3 . 15600 }`) || strings.Contains(initial, "8080") {
		t.Fatalf("the source must be protected before the first binding request: %s", initial)
	}
	if strings.Contains(r.entries(uplink{}, nil), "15600") {
		t.Fatal("stale source exception after shutdown")
	}
	dir := t.TempDir()
	if err := writeIncludes(dir, ipv4, r.hooks); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(dir + "/fw4-ipv4/srcnat-pre.nft"); err != nil || !strings.Contains(string(data), "@qd_bind_tcp counter return") {
		t.Fatalf("missing source exception on fw4 reload: %s %v", data, err)
	}
	r.bindings = map[string]*bindingState{"pinned": {}}
	for _, port := range []int{1234, 1234, 1235} {
		r.recordBinding(active, bindingEvent{observation: observation{name: "pinned", mapped: netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), uint16(port))}})
	}
	closed := make(chan struct{})
	close(closed)
	if r.recordBinding(active, bindingEvent{observation: observation{name: "pinned"}, done: closed}) {
		t.Fatal("retired socket cleared active mapping")
	}
	check := &publicCheck{rule: rule}
	r.setChecks([]*publicCheck{check})
	r.report(uplink{}, active, nil, nil)
	batch := r.entries(uplink{}, active)
	if !strings.Contains(batch, `"eth2" . 100.64.1.3 . 15600 : 100.64.1.3 . 8080`) || check.wan.device != "eth2" || !strings.Contains(r.notes["pinned"], "应答 3 · 映射变化 1") {
		t.Fatal(batch, r.notes)
	}
	r.blockedDevices = map[string]bool{"eth2": true}
	r.bindings["pinned"].link = uplink{"eth2", netip.MustParseAddr("100.64.1.3")}
	r.refreshBindings(uplink{}, active)
	r.report(uplink{}, active, nil, nil)
	if len(active) != 0 || !strings.Contains(r.notes["pinned"], "wan 区域") || strings.Contains(r.entries(uplink{}, active), "15600") {
		t.Fatal("binding survived outside wan zone", r.notes)
	}
	clear(r.blockedDevices)
	r.refreshBindings(uplink{}, active)
	if !r.bindings["pinned"].link.addr.IsValid() || r.recordBinding(active, bindingEvent{observation: observation{name: "pinned", mapped: netip.MustParseAddrPort("1.1.1.1:1234")}, done: closed}) || len(active) != 0 {
		t.Fatal("retired socket restored a stale mapping")
	}
	delete(r.lookups, "backup")
	wan := uplink{"eth1", netip.MustParseAddr("100.64.1.2")}
	r.report(wan, active, nil, nil)
	if strings.Contains(r.entries(wan, active), "15600") || len(r.mappings) != 0 || check.target.IsValid() {
		t.Fatal("missing pinned address fell back to primary WAN")
	}
	for _, bad := range []string{"bad name", "backup | ::1", "backup | 2001:db8::1", "backup | 127.0.0.1", "backup | "} {
		rule["lookup"] = bad
		if _, err := parseSettings([]section{main, rule}); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestForwardRangeAndTraffic(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	rule := section{".name": "ports", ".type": "forward", "enabled": "1", "proto": "udp", "port": "65533-65535", "dest": "8000-8002", "target": "192.168.50.8"}
	cfg, err := parseSettings([]section{main, rule})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := g.routes[ipv4]
	wan := uplink{"wan0", netip.MustParseAddr("100.64.1.2")}
	r.report(wan, nil, nil, nil)
	batch := r.entries(wan, nil)
	for i := 0; i < 3; i++ {
		if !strings.Contains(batch, fmt.Sprintf("100.64.1.2 . %d : 192.168.50.8 . %d", 65533+i, 8000+i)) {
			t.Fatal(batch)
		}
	}
	keys := map[flowKey]string{}
	counts := map[string]flowCounts{}
	r.trafficKeys(keys, counts)
	line := "ipv4 2 udp 17 50 src=1.1.1.1 dst=100.64.1.2 sport=9999 dport=65535 packets=1 bytes=60 src=192.168.50.8 dst=1.1.1.1 sport=8002 dport=9999 packets=1 bytes=42 [ASSURED]\n"
	input := line + strings.Replace(line, "8002", "8001", 1) + strings.Replace(line, "udp", "tcp", 1) + strings.ReplaceAll(strings.Replace(line, "65535", "65533", 1), "8002", "8000")
	if err := countFlows(strings.NewReader(input), keys, counts); err != nil || counts["ports"] != (flowCounts{entries: 2, in: 120, out: 84}) {
		t.Fatal(counts, err)
	}
	if err := countFlows(strings.NewReader(strings.ReplaceAll(line, "bytes=42", "")), keys, counts); err != nil || !counts["ports"].missingBytes {
		t.Fatal("missing accounting not detected")
	}
	conflict := maps.Clone(rule)
	conflict[".name"], conflict["port"], conflict["dest"] = "other", "65534", "80"
	if _, err := parseSettings([]section{main, rule, conflict}); err == nil {
		t.Fatal("overlapping ports accepted")
	}
	for _, bad := range []string{"8001-8000", "1-257", "0-1", "65535-65536", "1-2-3", "mapped", "1"} {
		rule["dest"] = bad
		if _, err := parseSettings([]section{main, rule}); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestMappedAddress(t *testing.T) {
	req := [20]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	mapped := []byte{0, 1, 0, 8, 0, 1, 0x04, 0xd2, 198, 51, 100, 20}
	mapped6 := []byte{0, 1, 0, 20, 0, 2, 0x04, 0xd2, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	// RFC 5769 2.2 的 XOR-MAPPED-ADDRESS，对应 192.0.2.1:32853。
	xor := []byte{0, 0x20, 0, 8, 0, 1, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43}
	response := func(attrs ...[]byte) []byte {
		msg := append([]byte(nil), req[:]...)
		msg[0] = 1
		for _, attr := range attrs {
			msg = append(msg, attr...)
		}
		binary.BigEndian.PutUint16(msg[2:], uint16(len(msg)-20))
		return msg
	}
	for _, tc := range []struct {
		msg  []byte
		want string
	}{
		{response(mapped), "198.51.100.20:1234"},
		{response(mapped6), "[2001:db8::1]:1234"},
		{response(xor), "192.0.2.1:32853"},
		{response(mapped, xor), "192.0.2.1:32853"},
	} {
		got, err := mappedAddress(req, tc.msg)
		if err != nil || got.String() != tc.want {
			t.Errorf("want %s, got %v (%v)", tc.want, got, err)
		}
	}
	wrongID := response(xor)
	wrongID[19]++
	wrongLength := response(xor)
	wrongLength[3]++
	wrongFamily := response(mapped6)
	wrongFamily[25] = 1
	for _, msg := range [][]byte{nil, response(), wrongID, wrongLength, wrongFamily, response(mapped6[:12]), response(xor[:8]), response(xor)[:31]} {
		if got, err := mappedAddress(req, msg); !errors.Is(err, errBinding) || got.IsValid() {
			t.Errorf("accepted invalid binding %x as %v", msg, got)
		}
	}
}

func TestRFC5769IPv6(t *testing.T) {
	// RFC 5769 §2.3, using the published transaction ID and XOR-MAPPED-ADDRESS.
	msg, err := hex.DecodeString("010100182112a442b7e7a701bc34d686fa87dfae002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9")
	if err != nil {
		t.Fatal(err)
	}
	var req [20]byte
	copy(req[4:], msg[4:20])
	got, err := mappedAddress(req, msg)
	if err != nil || got.String() != "[2001:db8:1234:5678:11:2233:4455:6677]:32853" {
		t.Fatalf("IPv6 mapping %v, error %v", got, err)
	}
}

func TestForwardingByProtocolAndMapping(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	tcp := section{".name": "files", ".type": "forward", "enabled": "1", "proto": "tcp", "port": "15000", "target": "192.168.51.2", "dest": "9000"}
	udp := section{".name": "media", ".type": "stun", "enabled": "1", "proto": "udp", "port": "15000", "target": "192.168.51.3", "dest": "9001", "server": "stun.example:3478"}
	cfg, err := parseSettings([]section{main, tcp, udp})
	if err != nil {
		t.Fatal(err)
	}
	wan := uplink{device: "pppoe-wan", addr: netip.MustParseAddr("192.0.2.1")}
	active := map[string]observation{"media": {name: "media", mapped: netip.MustParseAddrPort("203.0.113.1:51000"), at: time.Now()}}
	group := newRouteGroup(ipv4, cfg)
	group.routes = cfg.all
	batch := group.entries(wan, active)
	for _, want := range []string{
		`qd_tcp { "pppoe-wan" . 192.0.2.1 . 15000 : 192.168.51.2 . 9000 }`,
		`qd_udp { "pppoe-wan" . 192.0.2.1 . 15000 : 192.168.51.3 . 9001 }`,
	} {
		if !strings.Contains(batch, want) {
			t.Errorf("missing %q in %s", want, batch)
		}
	}
	if strings.Contains(batch, "51000") {
		t.Errorf("public STUN port appeared in nft batch: %s", batch)
	}
	expired := group.entries(wan, nil)
	if strings.Contains(expired, "192.168.51.3") || !strings.Contains(expired, "flush map inet fw4 qd_udp") || !strings.Contains(expired, "192.168.51.2") {
		t.Errorf("wrong state after expiry: %s", expired)
	}
	if offline := group.entries(uplink{}, active); strings.Contains(offline, "add element") {
		t.Errorf("WAN down: %s", offline)
	}
	udp["proto"] = "tcp"
	if _, err := parseSettings([]section{main, tcp, udp}); err == nil {
		t.Error("duplicate TCP port accepted")
	}
	web := section{".name": "web1", ".type": "site", "enabled": "1", "host": "files.example", "port": "15000", "action": "proxy", "upstream": "http://192.168.51.2"}
	if _, err := parseSettings([]section{main, web, tcp}); err == nil {
		t.Error("Web listener and TCP forward port conflict accepted")
	}
}

func TestSTUNLocalTCP(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	rule := section{".name": "peer", ".type": "stun", "enabled": "1", "proto": "tcp", "port": "15000", "target": "local", "dest": "9000", "server": "stun.example:3478"}
	cfg, err := parseSettings([]section{main, rule})
	if err != nil {
		t.Fatal(err)
	}
	group := newRouteGroup(ipv4, cfg)
	group.routes = cfg.all
	wan := uplink{"eth1", netip.MustParseAddr("192.0.2.1")}
	active := map[string]observation{"peer": {mapped: netip.MustParseAddrPort("203.0.113.1:51000")}}
	batch := group.entries(wan, active)
	if !strings.Contains(batch, `qd_tcp { "eth1" . 192.0.2.1 . 15000 : 192.0.2.1 . 9000 }`) ||
		!strings.Contains(batch, `qd_web { "eth1" . 192.0.2.1 . 15000 . 192.0.2.1 . 9000 }`) ||
		strings.Contains(batch, "add element inet fw4 qd_pass_tcp") || strings.Contains(group.entries(wan, nil), "add element") {
		t.Fatalf("incorrect local target or stale input rule: %s", batch)
	}
	for key, value := range map[string]string{"target": "web", "proto": "udp", "dest": "mapped", "port": "9000", "nat46": "1"} {
		old := rule[key]
		rule[key] = value
		if _, err := parseSettings([]section{main, rule}); err == nil {
			t.Errorf("accepted %s=%s", key, value)
		}
		rule[key] = old
	}
}

func TestLocalForwardUsesSelectedWAN(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	rule := section{".name": "peer", ".type": "forward", "enabled": "1", "proto": "tcp", "port": "15000", "target": "local", "dest": "15000", "lookup": "backup | 192.0.2.2"}
	cfg, err := parseSettings([]section{main, rule})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := g.routes[ipv4]
	r.lookups["backup"] = interfaceStatus{Device: "eth2", V4: []interfaceAddress{{Address: "192.0.2.2"}}}
	wan := uplink{"eth1", netip.MustParseAddr("192.0.2.1")}
	batch := r.entries(wan, nil)
	r.report(wan, nil, nil, nil)
	if !strings.Contains(batch, `qd_web { "eth2" . 192.0.2.2 . 15000 . 192.0.2.2 . 15000 }`) ||
		strings.Contains(batch, "add element inet fw4 qd_tcp") || !strings.Contains(r.notes["peer"], "本机服务已放行") {
		t.Fatal(batch, r.notes)
	}
	r.routes[0]["dest"] = "9000"
	if batch := r.entries(wan, nil); !strings.Contains(batch, `qd_tcp { "eth2" . 192.0.2.2 . 15000 : 192.0.2.2 . 9000 }`) {
		t.Fatal(batch)
	}
	delete(r.lookups, "backup")
	if strings.Contains(r.entries(wan, nil), "add element") {
		t.Fatal("lost WAN unexpectedly fell back to another interface")
	}
}

func TestSTUNSourceRewrite(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	rule := section{".name": "easy", ".type": "stun", "enabled": "1", "proto": "tcp", "port": "32055", "dest": "32056", "target": "local", "server": "stun.example:3478", "rewrite_source": "1"}
	for _, tc := range []struct{ family, addr, mapped string }{
		{ipv4, "100.64.0.2", "203.0.113.1:51000"},
		{ipv6, "2001:db8::2", "[2001:db8::1]:51000"},
	} {
		rule["family"] = tc.family
		r := createGateway(t, main, rule).routes[tc.family]
		wan := uplink{"wan0", netip.MustParseAddr(tc.addr)}
		dir := t.TempDir()
		if err := writeIncludes(dir, tc.family, r.hooks); err != nil {
			t.Fatal(err)
		}
		pre, err := os.ReadFile(dir + "/fw4-" + tc.family + "/srcnat-pre.nft")
		if err != nil || !strings.Contains(string(pre), "meta iif 0") || !strings.Contains(string(pre), "tcp dport map @"+r.prefix+"stun_snat") {
			t.Fatal(err, string(pre))
		}
		active := map[string]observation{}
		if batch := r.entries(wan, active); strings.Contains(batch, "add element") || strings.Contains(batch, "stun_snat") {
			t.Fatal(batch)
		}
		active["easy"] = observation{mapped: netip.MustParseAddrPort(tc.mapped)}
		batch := r.entries(wan, active)
		if strings.Contains(batch, "32055") || strings.Contains(batch, "add element inet fw4 "+r.prefix+"tcp ") || strings.Count(batch, "32056") != 2 {
			t.Fatal(batch)
		}
		r.bindings = map[string]*bindingState{"easy": {replies: 1}}
		r.report(wan, active, nil, nil)
		if note := r.notes["easy"]; !strings.Contains(note, tc.mapped) || strings.Contains(note, tc.addr) || strings.Contains(note, "wan0") {
			t.Fatal(note)
		}
		keys := map[flowKey]string{}
		r.trafficKeys(keys, map[string]flowCounts{})
		service := netip.AddrPortFrom(wan.addr, 32056)
		if keys[flowKey{"tcp", service, service}] != "easy" || !strings.Contains(r.entries(wan, nil), "flush map inet fw4 "+r.prefix+"stun_snat") {
			t.Fatal(keys)
		}
	}
	rule["family"] = ipv4
	for _, change := range []section{{"proto": "udp"}, {"target": "192.168.50.2"}, {"dest": "mapped"}, {"dest": "32055"}, {"rewrite_source": "yes"}, {".type": "forward"}} {
		invalid := maps.Clone(rule)
		maps.Copy(invalid, change)
		if _, err := parseSettings([]section{main, invalid}); err == nil {
			t.Errorf("accepted %v", change)
		}
	}
	other := section{".name": "other", ".type": "forward", "enabled": "1", "proto": "tcp", "port": "32056-32057", "target": "192.168.50.2", "dest": "8000-8001"}
	if _, err := parseSettings([]section{main, rule, other}); err == nil {
		t.Fatal("accepted overlapping service port")
	}
}

func TestSharedWebAccess(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	first := section{".name": "first", ".type": "site", "enabled": "1", "host": "one.example", "port": "10447", "action": "text"}
	second := maps.Clone(first)
	second[".name"], second["host"] = "second", "two.example"
	if g := createGateway(t, main, first, second); len(g.routes) != 0 {
		t.Fatal("new sites unexpectedly opened firewall ports")
	}
	for _, access := range []section{
		{".name": "web6", ".type": "forward", "enabled": "1", "family": ipv6, "port": "10447", "target": "web", "dest": "10447", "proto": "tcp"},
		{".name": "web6", ".type": "web_access", "enabled": "1", "family": ipv6, "port": "10447"},
	} {
		r := createGateway(t, main, first, second, access).routes[ipv6]
		wan := uplink{"wan0", netip.MustParseAddr("2001:db8::2")}
		batch := r.entries(wan, nil)
		r.report(wan, nil, nil, nil)
		if strings.Count(batch, "add element inet fw4 qd6_web ") != 1 || strings.Contains(batch, "add element inet fw4 qd6_tcp ") || !strings.Contains(r.notes["web6"], "Web 外网访问已放行") {
			t.Fatal(batch, r.notes)
		}
		if _, err := parseSettings([]section{main, access}); err == nil {
			t.Fatal("opened a port without a Web listener")
		}
	}
}

func TestForwardFollowsSTUNPort(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	stun := section{".name": "bt", ".type": "stun", "enabled": "1", "proto": "tcp", "port": "15000", "target": "192.168.51.5", "dest": "mapped", "server": "stun.example:3478"}
	follow := section{".name": "bt_udp", ".type": "forward", "enabled": "1", "proto": "udp", "port": "15000", "target": stun["target"], "dest": "mapped", "mapping": "bt"}
	cfg, err := parseSettings([]section{main, stun, follow})
	if err != nil {
		t.Fatal(err)
	}
	group := newRouteGroup(ipv4, cfg)
	group.routes = cfg.all
	check := &publicCheck{rule: follow}
	group.setChecks([]*publicCheck{check})
	wan := uplink{"eth1", netip.MustParseAddr("192.0.2.1")}
	for _, port := range []uint16{51000, 51001, 0, 51001} {
		active := make(map[string]observation)
		if port != 0 {
			active["bt"] = observation{mapped: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.1"), port)}
		}
		batch := group.entries(wan, active)
		group.report(wan, active, nil, nil)
		if port == 0 {
			if strings.Contains(batch, "add element") || check.target.IsValid() || !strings.Contains(group.notes["bt_udp"], "等待") {
				t.Fatal("expired mapping kept forwarding or probing")
			}
			continue
		}
		if strings.Count(batch, fmt.Sprintf("15000 : 192.168.51.5 . %d }", port)) != 2 || check.target != netip.AddrPortFrom(wan.addr, 15000) {
			t.Fatalf("wrong TCP/UDP destination or ordinary UDP probe target: %v %s", check.target, batch)
		}
		if check.result != "" {
			t.Fatal("previous probe result survived a backend port change")
		}
		check.result = "old success"
	}
	for _, name := range []string{"", "missing", "bt_udp"} {
		follow["mapping"] = name
		if _, err := parseSettings([]section{main, stun, follow}); err == nil {
			t.Errorf("accepted invalid source %q", name)
		}
	}
	follow["mapping"], follow["family"], follow["target"] = "bt", ipv6, "fd00::5"
	if _, err := parseSettings([]section{main, stun, follow}); err == nil {
		t.Fatal("accepted cross-family mapping dependency")
	}
}

func TestSTUNFollowsAnotherPort(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	tcp := section{".name": "bt", ".type": "stun", "enabled": "1", "proto": "tcp", "port": "15000", "target": "192.168.51.5", "dest": "mapped", "server": "stun.example:3478"}
	udp := maps.Clone(tcp)
	udp[".name"], udp["proto"], udp["mapping"] = "bt_udp", "udp", "bt"
	cfg, err := parseSettings([]section{main, udp, tcp})
	if err != nil {
		t.Fatal(err)
	}
	group := newRouteGroup(ipv4, cfg)
	group.routes = cfg.all
	check := &publicCheck{rule: udp}
	group.setChecks([]*publicCheck{check})
	wan := uplink{"eth1", netip.MustParseAddr("192.0.2.1")}
	for _, ports := range [][2]uint16{{51000, 52000}, {51001, 52000}, {51001, 52001}, {51001, 0}, {51001, 52001}, {0, 52001}, {51002, 52001}} {
		backend, external := ports[0], ports[1]
		active := map[string]observation{}
		if backend != 0 {
			active["bt"] = observation{mapped: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.1"), backend)}
		}
		if external != 0 {
			active["bt_udp"] = observation{mapped: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.2"), external)}
		}
		batch := group.entries(wan, active)
		group.report(wan, active, nil, nil)
		if check.result != "" || group.mappings["bt"] != active["bt"].mapped {
			t.Fatalf("stale probe result or incorrect TCP mapping for %v", ports)
		}
		if backend == 0 || external == 0 {
			if strings.Contains(batch, "add element inet fw4 qd_udp") || strings.Contains(batch, "add element inet fw4 qd_pass_udp") ||
				check.target.IsValid() || group.mappings["bt_udp"].IsValid() || !strings.Contains(group.notes["bt_udp"], "等待") {
				t.Fatalf("UDP still active after expiry for %v", ports)
			}
			continue
		}
		want := active["bt_udp"].mapped
		if check.target != want || group.mappings["bt_udp"] != want || check.backendPort != backend ||
			strings.Count(batch, fmt.Sprintf("15000 : 192.168.51.5 . %d }", backend)) != 2 ||
			!strings.Contains(group.notes["bt_udp"], fmt.Sprintf("目标端口 %d", backend)) {
			t.Fatalf("wrong UDP endpoint or backend for %v: %v %s", ports, check.target, batch)
		}
		check.result = "old success"
	}
	for _, change := range []section{
		{"mapping": "missing"}, {"mapping": "bt_udp"}, {"endpoint": "http://192.168.51.5/api/v2/app/setPreferences"},
		{"family": ipv6, "target": "fd00::5"}, {"nat46": "1", "target": "fd00::5"},
	} {
		invalid := maps.Clone(udp)
		maps.Copy(invalid, change)
		if _, err := parseSettings([]section{main, tcp, invalid}); err == nil {
			t.Fatalf("accepted invalid linked STUN rule %v", change)
		}
	}
	tcp["mapping"] = "bt_udp"
	if _, err := parseSettings([]section{main, tcp, udp}); err == nil {
		t.Fatal("accepted a cycle between STUN rules")
	}
}

func TestDirectIPv6Host(t *testing.T) {
	var lan interfaceStatus
	if err := json.Unmarshal([]byte(`{"ipv6-address":[{"address":"fd00::1","mask":64}],"ipv6-prefix-assignment":[
		{"mask":64,"preferred":0,"local-address":{"address":"2001:db8:1::1"}},
		{"mask":60,"local-address":{"address":"2001:db8:2:10::1"}}]}`), &lan); err != nil {
		t.Fatal(err)
	}
	if got := lan.hostIPv6("::abcd:1234:5678:9abc"); got.String() != "2001:db8:2:10:abcd:1234:5678:9abc" {
		t.Fatalf("wrong delegated subnet or host ID: %s", got)
	}
	lan.Assignments = nil
	lan.V6 = append(lan.V6, interfaceAddress{Address: "2001:db8:5::42", Mask: 64})
	if got := lan.hostIPv6("::42"); got.IsValid() {
		t.Fatalf("router address accepted: %s", got)
	}
	lan.V6[1].Mask = 128
	if got := lan.hostIPv6("::43"); got.IsValid() {
		t.Fatalf("host selected outside interface prefix: %s", got)
	}
}

func TestDirectIPv6FollowsMapping(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	stun := section{".name": "bt", ".type": "stun", "enabled": "1", "proto": "tcp", "port": "15512", "target": "192.168.52.2", "dest": "mapped", "server": "stun.example:3478"}
	linked := section{".name": "bt6", ".type": "forward", "enabled": "1", "family": ipv6, "proto": "tcp", "target": "::42", "lookup": "lan", "port": "mapped", "mapping": "bt"}
	udp := maps.Clone(linked)
	udp[".name"], udp["proto"] = "bt6_udp", "udp"
	fixed := section{".name": "fixed", ".type": "forward", "enabled": "1", "family": ipv6, "proto": "tcp", "target": "::43", "lookup": "lan", "port": "9556"}
	site := section{".name": "site", ".type": "site", "enabled": "1", "family": ipv6, "host": "example.test", "port": "9556", "action": "redirect", "upstream": "https://example.test"}
	c, err := parseSettings([]section{main, stun, linked, udp, fixed, site})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(c)
	if err != nil {
		t.Fatal(err)
	}
	defer g.retireWebTables()
	v4, v6 := g.routes[ipv4], g.routes[ipv6]
	wan := uplink{"ext", netip.MustParseAddr("192.0.2.1")}
	for _, group := range g.routes {
		group.lookups["wan6"] = interfaceStatus{Device: "ext6"}
		group.lookups["lan"] = interfaceStatus{Device: "lan0", V6: []interfaceAddress{{Address: "2001:db8:1::1", Mask: 64}}}
	}
	batch := v6.entries(uplink{device: "ext6"}, nil)
	if !strings.Contains(batch, `qd6_lan6_tcp { "ext6" . "lan0" . 2001:db8:1::43 . 9556 }`) || strings.Contains(batch, "add element inet fw4 qd6_tcp") {
		t.Fatalf("incorrect fixed rule on unnumbered WAN6: %s", batch)
	}
	check := &publicCheck{rule: linked}
	v4.setChecks([]*publicCheck{check})
	active := map[string]observation{}
	for _, port := range []uint16{40500, 40501, 0, 40501} {
		if port == 0 {
			delete(active, "bt")
		} else {
			active["bt"] = observation{mapped: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.88"), port)}
		}
		batch := v4.entries(wan, active)
		v4.report(wan, active, nil, nil)
		if port == 0 {
			if strings.Contains(batch, "add element") || check.target.IsValid() || !strings.Contains(v4.notes["bt6"], "等待 STUN") {
				t.Fatal("stale IPv6 permission or probe after expiration")
			}
			continue
		}
		for _, proto := range []string{"tcp", "udp"} {
			want := fmt.Sprintf(`qd_lan6_%s { "ext6" . "lan0" . 2001:db8:1::42 . %d }`, proto, port)
			if !strings.Contains(batch, want) {
				t.Fatalf("missing %s in %s", want, batch)
			}
		}
		if strings.Count(batch, "2001:db8:1::42") != 2 || check.target != netip.AddrPortFrom(netip.MustParseAddr("2001:db8:1::42"), port) || check.result != "" {
			t.Fatalf("unexpected translation or stale probe: %v %s", check.target, batch)
		}
		check.result = "previous success"
	}
	for _, device := range []string{"ext6", ""} {
		v4.lookups["lan"] = interfaceStatus{Device: device, V6: []interfaceAddress{{Address: "2001:db8:1::1", Mask: 64}}}
		batch := v4.entries(wan, active)
		v4.report(wan, active, nil, nil)
		if strings.Contains(batch, "add element inet fw4 qd_lan6_") || check.target.IsValid() || !strings.Contains(batch, "192.168.52.2 . 40501") {
			t.Fatalf("invalid LAN must withdraw IPv6 alone: %s", batch)
		}
	}
	for _, bad := range []section{
		{"lookup": ""}, {"lookup": "wan6"}, {"lookup": "bad.name"}, {"family": ipv4}, {"nat46": "1"},
		{"target": "::"}, {"target": "::1"}, {"target": "::42%lan"}, {"target": "::a:b:c:d:e"}, {"target": "::ffff:1:2"},
		{"mapping": "missing"}, {"dest": "1234"}, {"port": "0"}, {"port": "9556"}, {"target": "fd00::42"},
	} {
		rule := maps.Clone(linked)
		maps.Copy(rule, bad)
		if _, err := parseSettings([]section{main, stun, rule}); err == nil {
			t.Errorf("invalid direct IPv6 rule accepted: %v", bad)
		}
	}
}

func TestHooksPresentDetectsFirewallReload(t *testing.T) {
	groups := []*routeGroup{newRouteGroup(ipv4, &settings{}), newRouteGroup(ipv6, &settings{})}
	var rules strings.Builder
	for _, chain := range []string{"dstnat", "forward_wan", "input_wan", "mangle_prerouting"} {
		fmt.Fprintf(&rules, "\tchain %s { # handle 1\n", chain)
		for _, group := range groups {
			for _, rule := range group.hooks {
				if rule.chain == chain {
					fmt.Fprintf(&rules, "\t\t%s # handle 2\n", rule.rule)
				}
			}
		}
		rules.WriteString("\t\tjump reject_from_wan # handle 48\n\t}\n")
	}
	for _, group := range groups {
		if !group.hooksPresent(rules.String()) {
			t.Fatalf("%s hooks were reported missing", group.family)
		}
		partial := strings.Replace(rules.String(), "@"+group.prefix+"pass_udp ", "", 1)
		if group.hooksPresent(partial) {
			t.Fatal("a fw4 reload that removed a hook was not detected")
		}
		setup, err := group.installHooks(partial)
		if err != nil || strings.Count(setup, "rule inet fw4") != 1 || !strings.Contains(setup, "insert rule inet fw4 forward_wan position 48 ") {
			t.Fatalf("unexpected hook restoration: %v %s", err, setup)
		}
	}
}

func TestDNATBeforeWANZone(t *testing.T) {
	for _, family := range []string{ipv4, ipv6} {
		r := newRouteGroup(family, &settings{})
		r.cross = translationFor(family)
		r.addTranslationHooks()
		var table strings.Builder
		table.WriteString("\tchain dstnat {\n\t\tiifname \"pppoe-wan\" jump dstnat_wan comment \"!fw4: WAN DNAT\" # handle 42\n\t}\n")
		chains := map[string]bool{"dstnat": true}
		for _, h := range r.hooks {
			if !chains[h.chain] {
				fmt.Fprintf(&table, "\tchain %s { # handle 1\n\t}\n", h.chain)
				chains[h.chain] = true
			}
		}
		batch, err := r.installHooks(table.String())
		if err != nil || strings.Count(batch, "insert rule inet fw4 dstnat position 42 ") != 4 {
			t.Fatalf("%s DNAT hooks must precede dstnat_wan: %v\n%s", family, err, batch)
		}
		var after strings.Builder
		after.WriteString(table.String())
		for i, h := range r.hooks {
			line := fmt.Sprintf("\t\t%s # handle %d\n", h.rule, 100+i)
			anchor := fmt.Sprintf("\tchain %s { # handle 1\n", h.chain)
			if h.chain == "dstnat" {
				anchor = "comment \"!fw4: WAN DNAT\" # handle 42\n"
			}
			updated := strings.Replace(after.String(), anchor, anchor+line, 1)
			after.Reset()
			after.WriteString(updated)
		}
		if r.hooksPresent(after.String()) {
			t.Fatalf("%s accepted DNAT hooks after dstnat_wan", family)
		}
		repair, err := r.installHooks(after.String())
		if err != nil || strings.Count(repair, "delete rule inet fw4 dstnat handle ") != 4 ||
			strings.Count(repair, "insert rule inet fw4 dstnat position 42 ") != 4 ||
			strings.Contains(repair, "handle 42\n") {
			t.Fatalf("%s DNAT repair changed unexpected rules: %v\n%s", family, err, repair)
		}
		duplicate := strings.Replace(after.String(), "\t\tiifname", "\t\t"+r.hooks[0].rule+" # handle 80\n\t\tiifname", 1)
		repair, err = r.installHooks(duplicate)
		if err != nil || !strings.Contains(repair, "delete rule inet fw4 dstnat handle 80\n") {
			t.Fatalf("%s retained duplicate DNAT reference: %v\n%s", family, err, repair)
		}
	}
}

func TestFW4ReloadIncludes(t *testing.T) {
	dir := t.TempDir()
	for _, family := range []string{ipv4, ipv6} {
		r := newRouteGroup(family, &settings{})
		r.cross = translationFor(family)
		r.addTranslationHooks()
		if err := writeIncludes(dir, family, r.hooks); err != nil {
			t.Fatal(err)
		}
		path := dir + "/fw4-" + family + "/"
		table, err := os.ReadFile(path + "table.nft")
		if err != nil || strings.Count(string(table), "timeout 45s;") != len(r.hooks) || strings.Contains(string(table), "elements") {
			t.Fatalf("expected only declarations with expiring elements: %s (%v)", table, err)
		}
		raw, err := os.ReadFile(path + "raw_prerouting.nft")
		want := fmt.Sprintf("iifname @%sx_csum ip6 saddr %s ip6 daddr %s udp checksum 0 counter udp checksum set 0xffff\n", r.prefix, r.cross.v6Local, r.cross.v6Remote)
		if err != nil || string(raw) != want {
			t.Fatalf("%s: missing scoped UDP checksum normalization: %s (%v)", family, raw, err)
		}
		if family == ipv6 {
			reply, err := os.ReadFile(path + "mangle_prerouting.nft")
			for _, proto := range []string{"tcp", "udp"} {
				want := "ct direction reply ct status dnat ct original ip6 daddr . ct original proto-dst . ip6 saddr . " + proto + " sport @qd6_reply_" + proto + " counter ip6 saddr set ct original ip6 daddr"
				if err != nil || !strings.Contains(string(reply), want) {
					t.Fatalf("missing scoped %s reply hook: %s (%v)", proto, reply, err)
				}
			}
		}
		for _, h := range r.hooks {
			chain, err := os.ReadFile(path + h.chain + ".nft")
			if err != nil || strings.Count(string(chain), h.rule+"\n") != 1 {
				t.Fatalf("%s hook missing or duplicated: %s (%v)", h.name, chain, err)
			}
		}
	}
	base := newRouteGroup(ipv4, &settings{})
	if err := writeIncludes(dir, ipv4, base.hooks); err != nil {
		t.Fatal(err)
	}
	for _, chain := range []string{"srcnat", "raw_prerouting"} {
		if _, err := os.Stat(dir + "/fw4-ipv4/" + chain + ".nft"); !os.IsNotExist(err) {
			t.Fatalf("%s translation hook survived same-family fallback", chain)
		}
	}
	if err := writeIncludes(dir, ipv4, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir + "/fw4-ipv4"); !os.IsNotExist(err) {
		t.Fatal("disabled family still published")
	}
	if _, err := os.Stat(dir + "/fw4-ipv6/srcnat.nft"); err != nil {
		t.Fatal(err)
	}
}

func TestDualStackIndependence(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1", "wan6": "uplink6"}
	v4 := section{".name": "s4", ".type": "stun", "enabled": "1", "proto": "udp", "port": "15000", "target": "192.168.50.10", "dest": "9000", "server": "stun.example:3478"}
	v6 := section{".name": "s6", ".type": "stun", "enabled": "1", "family": "ipv6", "proto": "udp", "port": "15000", "target": "fd12::10", "dest": "9000", "server": "[2001:db8::22]:3478"}
	cfg, err := parseSettings([]section{main, v4, v6})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.routes) != 2 || g.routes[ipv6].wan != "uplink6" || g.routes[ipv4].wan != "wan" {
		t.Fatalf("wrong routing groups %v", g.routes)
	}
	wan := uplink{device: "pppoe-wan", addr: netip.MustParseAddr("2001:db8::1")}
	a4 := map[string]observation{"s4": {mapped: netip.MustParseAddrPort("192.0.2.1:4555")}}
	a6 := map[string]observation{"s6": {mapped: netip.MustParseAddrPort("[2001:db8::1]:4555")}}
	r := g.routes[ipv6]
	batch := r.entries(wan, a6)
	if !strings.Contains(batch, "qd6_reply_udp { 2001:db8::1 . 15000 . fd12::10 . 9000 }") {
		t.Fatalf("missing IPv6 UDP reply tuple: %s", batch)
	}
	if !strings.Contains(batch, `qd6_udp { "pppoe-wan" . 2001:db8::1 . 15000 : fd12::10 . 9000 }`) || strings.Contains(batch, "qd_") || strings.Contains(batch, "4555") {
		t.Fatalf("wrong IPv6 batch %s", batch)
	}
	g.routes[ipv4].report(uplink{"eth0", netip.MustParseAddr("192.0.2.1")}, a4, nil, g.changed)
	r.report(wan, a6, nil, g.changed)
	if g.mapping("s6") != a6["s6"].mapped || g.mapping("s4") != a4["s4"].mapped {
		t.Fatal("both STUN mappings must be visible")
	}
	r.report(wan, a6, errors.New("fw4 down"), g.changed)
	if g.mapping("s6").IsValid() || g.mapping("s4") != a4["s4"].mapped {
		t.Fatal("only the failed family's mapping should be withdrawn")
	}
	for _, bad := range []string{"192.168.50.1", "::ffff:192.168.50.1", "fe80::1", "fd12::2%eth0", "::1", "ff02::1"} {
		v6["target"] = bad
		if _, err := parseSettings([]section{main, v6}); err == nil {
			t.Errorf("accepted invalid IPv6 target %s", bad)
		}
	}
	v6["target"] = "2001:db8::10"
	v6["server"] = "192.0.2.1:3478"
	if _, err := parseSettings([]section{main, v6}); err == nil {
		t.Fatal("accepted an IPv4 STUN server in an IPv6 rule")
	}
}

func TestCrossFamilyForwarding(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	for _, tc := range []struct{ family, wan, target, local, prefix, device string }{
		{ipv4, "192.0.2.1", "fd12::99", "192.168.50.3", "qd_", "qd46"},
		{ipv6, "2001:db8::1", "192.168.50.3", "fd12::99", "qd6_", "qd64"},
	} {
		cross := section{".name": "cross", ".type": "stun", "enabled": "1", "family": tc.family, "proto": "udp", "port": "15100", "dest": "mapped", "server": "stun.example:3478", "target": tc.target, "nat46": "1"}
		plain := section{".name": "plain", ".type": "forward", "enabled": "1", "family": tc.family, "proto": "tcp", "port": "15100", "dest": "8000", "target": tc.local}
		cfg, err := parseSettings([]section{main, cross, plain})
		if err != nil {
			t.Fatal(err)
		}
		g, err := prepare(cfg)
		if err != nil {
			t.Fatal(err)
		}
		group := g.routes[tc.family]
		wan := uplink{"wan", netip.MustParseAddr(tc.wan)}
		active := map[string]observation{"cross": {mapped: netip.AddrPortFrom(wan.addr, 34567)}}
		group.report(wan, active, nil, nil)
		keys := map[flowKey]string{}
		counts := map[string]flowCounts{}
		group.trafficKeys(keys, counts)
		flow := fmt.Sprintf("%s udp src=%s dst=%s sport=1111 dport=15100 bytes=32 src=%s dst=%s sport=15100 dport=1111 bytes=41", tc.family, tc.local, tc.wan, group.cross.dst, tc.local)
		if err := countFlows(strings.NewReader(flow), keys, counts); err != nil || counts["cross"] != (flowCounts{entries: 1, in: 32, out: 41}) {
			t.Fatal("cross-family conntrack mismatch", counts, err)
		}
		batch := group.entries(wan, active)
		for _, want := range []string{
			tc.prefix + "x_udp { " + group.cross.translatedDst + " . 15100 : " + tc.target + " . 34567",
			"15100 : " + group.cross.dst + " . 15100",
			fmt.Sprintf("%sx_csum { %q }", tc.prefix, tc.device),
		} {
			if !strings.Contains(batch, want) {
				t.Errorf("missing %s in %s", want, batch)
			}
		}
		if tc.family == ipv6 {
			for _, want := range []string{
				"qd6_reply_udp { 2001:db8::1 . 15100 . " + group.cross.dst + " . 15100 }",
				"qd6_reply_tcp { 2001:db8::1 . 15100 . fd12::99 . 8000 }",
			} {
				if !strings.Contains(batch, want) {
					t.Errorf("missing %s in %s", want, batch)
				}
			}
		}
		if expired := group.entries(wan, nil); strings.Contains(expired, tc.target) || strings.Contains(expired, group.cross.dst) || strings.Contains(expired, "add element inet fw4 qd6_reply_udp") {
			t.Error("stale two-leg mapping after expiry")
		}
		group.crossErr = errors.New("module unavailable")
		group.report(wan, active, nil, g.changed)
		batch = group.entries(wan, active)
		if strings.Contains(batch, tc.target) || !strings.Contains(batch, tc.local) || g.mapping("cross").IsValid() || !strings.Contains(group.notes["plain"], "已启用") {
			t.Errorf("wrong fallback: %v %s", group.notes, batch)
		}
		cross["nat46"] = "0"
		if _, err := parseSettings([]section{main, cross}); err == nil {
			t.Fatal("implicit cross-family DNAT accepted")
		}
	}
}

func TestNAT46UDPAddressSum(t *testing.T) {
	// The AX6 MAP-T patch truncates this sum before folding the carry.
	// Both directions have an IPv4 to IPv6 leg, including the reply on qd64.
	for _, family := range []string{ipv4, ipv6} {
		pair := translationFor(family)
		var sum uint32
		for _, addr := range []string{pair.v4Local, pair.v4Remote} {
			ip := netip.MustParseAddr(addr).As4()
			sum += uint32(binary.LittleEndian.Uint16(ip[:2]))
			sum += uint32(binary.LittleEndian.Uint16(ip[2:]))
		}
		if sum > 0xffff {
			t.Errorf("%s: IPv4 address sum %#x loses carry in nat46 UDP translation", pair.device, sum)
		}
	}
}

func TestTranslationRouteOwnership(t *testing.T) {
	const owned = "fd46:7164:1::1 dev qd46 metric 1024 pref medium\n"
	if !routeOwnedBy(owned, "qd46") || routeOwnedBy(owned+"fd46:7164:1::1 dev lan\n", "qd46") || routeOwnedBy(owned, "qd4") {
		t.Fatal("route ownership must match every entry exactly")
	}
}

func TestPreferredWAN6Address(t *testing.T) {
	var zero int64
	list := []interfaceAddress{{Address: "fe80::1"}, {Address: "fd00::1"}, {Address: "2001:db8::1", Preferred: &zero}, {Address: "2001:db8::2", Valid: &zero}, {Address: "2001:db8::3"}}
	if got := selectAddress(list, true); got.String() != "2001:db8::3" {
		t.Errorf("wrong WAN6 address %v", got)
	}
	if got := selectAddress(list[:4], true); got.String() != "fd00::1" {
		t.Errorf("ULA fallback %v", got)
	}
}

func TestWANReachabilityHints(t *testing.T) {
	for _, tc := range []struct{ address, scope, hint string }{
		{netip.MustParseAddr("100.64.0.0").Prev().String(), "", "内核转发已启用"},
		{"100.64.0.0", "CGNAT", "上游端口映射"},
		{"100.127.255.255", "CGNAT", "上游端口映射"},
		{netip.MustParseAddr("100.127.255.255").Next().String(), "", "内核转发已启用"},
		{"192.168.50.1", "私有 IPv4", "上游端口映射"},
		{"fd00::1", "ULA", "可路由的 IPv6"},
		{"2001:db8::1", "", "内核转发已启用"},
	} {
		addr := netip.MustParseAddr(tc.address)
		family := ipv4
		if addr.Is6() {
			family = ipv6
		}
		group := newRouteGroup(family, &settings{})
		group.routes = []section{{".type": "forward", ".name": "plain"}}
		group.report(uplink{"wan", addr}, nil, nil, nil)
		if !strings.Contains(group.notes["plain"], tc.hint) || !strings.Contains(group.status, tc.scope) ||
			(tc.scope == "" && addressScope(addr) != "") {
			t.Errorf("%s: %s, %v", addr, group.status, group.notes)
		}
	}
}

func TestSTUNReachabilityUsesMapping(t *testing.T) {
	group := newRouteGroup(ipv4, &settings{})
	group.routes = []section{{".type": "stun", ".name": "entry"}}
	wan := uplink{"wan", netip.MustParseAddr("100.64.1.1")}
	for endpoint, hint := range map[string]string{
		"192.0.2.1:45678":  "",
		"100.64.1.2:32100": "共享地址（CGNAT）",
	} {
		mapped := netip.MustParseAddrPort(endpoint)
		active := map[string]observation{"entry": {mapped: mapped}}
		group.report(wan, active, nil, nil)
		want := endpoint + " · 已取得映射"
		if hint != "" {
			want += " · " + hint
		}
		if group.mappings["entry"] != mapped || group.notes["entry"] != want {
			t.Errorf("%s: %v", endpoint, group.notes)
		}
	}
	group.report(wan, nil, nil, nil)
	if group.notes["entry"] != "等待 STUN 响应" || len(group.mappings) != 0 {
		t.Fatalf("stale STUN status: %v", group.notes)
	}
}

func TestRemovalBatchKeepsOtherFamily(t *testing.T) {
	const table = "table inet fw4 {\n" +
		"\tmap qd_tcp { # handle 4\n\t\ttype ifname . ipv4_addr . inet_service : ipv4_addr . inet_service\n\t}\n" +
		"\tmap qd6_tcp { # handle 5\n\t\ttype ifname . ipv6_addr . inet_service : ipv6_addr . inet_service\n\t\ttimeout 45s\n\t}\n" +
		"\tmap qd6_udp { # handle 6\n\t\ttype inet_service : inet_service\n\t}\n" +
		"\tchain dstnat { # handle 1\n" +
		"\t\tredirect to :udp dport map @qd6_udp # handle 10\n" +
		"\t\tdnat ip to iifname . ip daddr . tcp dport map @qd_tcp # handle 7\n" +
		"\t\tdnat ip6 to iifname . ip6 daddr . tcp dport map @qd6_tcp # handle 8\n" +
		"\t\tdnat ip6 to iifname . ip6 daddr . tcp dport map @qd6_tcp_other # handle 9\n\t}\n}"
	group := newRouteGroup(ipv6, &settings{})
	if batch := group.removalBatch(table); batch != "delete rule inet fw4 dstnat handle 8\ndelete map inet fw4 qd6_tcp\n" {
		t.Fatalf("unexpected cleanup: %s", batch)
	}
	if batch := group.removalBatch("table inet fw4 {\n}"); batch != "" {
		t.Errorf("empty firewall was changed: %s", batch)
	}
}
