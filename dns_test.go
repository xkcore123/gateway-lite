package main

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type dnsTransport func(*http.Request) (*http.Response, error)

func TestCloudflareAuthenticationHeaders(t *testing.T) {
	for _, tc := range []struct {
		name, email, token string
	}{
		{name: "api token", token: "token-value"},
		{name: "global api key", email: "owner@example.com", token: "global-key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := cf{client: &http.Client{Transport: dnsTransport(func(r *http.Request) (*http.Response, error) {
				if tc.email != "" {
					if r.Header.Get("X-Auth-Email") != tc.email || r.Header.Get("X-Auth-Key") != tc.token || r.Header.Get("Authorization") != "" {
						t.Fatalf("unexpected global key headers: %v", r.Header)
					}
				} else if r.Header.Get("Authorization") != "Bearer "+tc.token || r.Header.Get("X-Auth-Email") != "" || r.Header.Get("X-Auth-Key") != "" {
					t.Fatalf("unexpected token headers: %v", r.Header)
				}
				w := httptest.NewRecorder()
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, "{\"success\":true,\"result\":[]}")
				return w.Result(), nil
			})}, email: tc.email, token: tc.token}
			var rows []record
			if err := api.request(t.Context(), http.MethodGet, "/zones/example/dns_records", nil, &rows); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCloudflareFindZone(t *testing.T) {
	parent, delegated := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for _, test := range []struct {
		name  string
		hosts []string
		want  string
	}{
		{"closest zone", []string{"_stun.host.child.example.com"}, delegated},
		{"root and wildcard", []string{"example.com", "*.example.com"}, parent},
		{"different zones", []string{"example.com", "host.child.example.com"}, ""},
		{"duplicate", []string{"duplicate.example.com"}, ""},
		{"denied", []string{"denied.example.com"}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			api := cf{token: "demo", client: &http.Client{Transport: dnsTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/client/v4/zones" || r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer demo" {
					t.Fatal("invalid zone request")
				}
				name := r.URL.Query().Get("name")
				rows := []map[string]string{}
				response := httptest.NewRecorder()
				switch name {
				case "example.com":
					rows = append(rows, map[string]string{"id": parent, "name": name})
				case "child.example.com":
					rows = append(rows, map[string]string{"id": delegated, "name": name})
				case "duplicate.example.com":
					rows = append(rows, map[string]string{"id": parent, "name": name}, map[string]string{"id": delegated, "name": name})
				case "denied.example.com":
					response.WriteHeader(http.StatusForbidden)
				case "_stun.host.child.example.com":
					t.Fatal("invalid zone label was queried")
				}
				json.NewEncoder(response).Encode(map[string]any{"success": true, "result": rows})
				return response.Result(), nil
			})}}
			got, err := api.findZone(t.Context(), test.hosts)
			if got != test.want || (err != nil) != (test.want == "") {
				t.Fatalf("zone %q, error %v", got, err)
			}
		})
	}
}

func TestDDNSNeighborSelection(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	zero := int64(0)
	lan := interfaceStatus{Device: "br-lan", V6: []interfaceAddress{{Address: "2606:4700:4700::1", Mask: 64}, {Address: "2606:4700:4701::1", Mask: 64, Preferred: &zero}}}
	rows := "fe80::42 lladdr " + mac + " REACHABLE\n2606:4700:4701::1a lladdr " + mac + " STALE\n2606:4700:4700::43 lladdr " + mac + " FAILED\n2606:4700:4700::42 dev br-lan lladdr " + mac + " REACHABLE\n"
	if got := lanNeighbors(lan, rows)[mac]; got.err != nil || got.addr.String() != "2606:4700:4700::42" {
		t.Fatal(got)
	}
	if got := lanNeighbors(lan, rows+"2606:4700:4700::44 lladdr "+mac+" STALE")[mac]; got.err == nil || got.addr.IsValid() {
		t.Fatal("ambiguous address selected", got)
	}
	for _, bad := range []string{"01:11:22:33:44:55", "00:00:00:00:00:00", "invalid"} {
		if validHostMAC(bad) {
			t.Fatal(bad)
		}
	}
}

func TestDeviceAAAAWithoutForward(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	device := section{
		".type": "ddns", ".name": "device", "enabled": "1", "provider": "cloudflare",
		"host": "device.example", "secret": "test", "source": "mac6", "lookup": "lan", "target": mac,
	}
	cfg, err := parseSettings([]section{main, device})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lan := interfaceStatus{Device: "br-lan", V6: []interfaceAddress{
		{Address: "2606:4700:4700::1111", Mask: 64},
		{Address: "2606:4700:4700::1001", Mask: 64},
		{Address: "2001:4860:4860::8888"},
	}}
	rows := "2606:4700:4700::1111 lladdr " + mac + " STALE\n" +
		"2606:4700:4700::42 lladdr " + mac + " REACHABLE\n" +
		"2001:4860:4860::8844 lladdr " + mac + " STALE\n"
	check := func(want string) {
		t.Helper()
		batch := updateBatch{
			interfaces: map[string]interfaceStatus{"lan": lan},
			neighbors:  map[string]map[string]addressResult{lan.Device: lanNeighbors(lan, rows)},
		}
		_, value, err := g.dnsValue(t.Context(), device, g.dnsEndpoint(device), &batch)
		if value != want || (err == nil) != (want != "") {
			t.Fatalf("want %q, got %q, %v", want, value, err)
		}
	}
	check("2606:4700:4700::42") // Ignore router addresses and a prefix without a mask.
	lan.V6[2].Mask = 64
	check("") // Two active prefixes: never choose between addresses arbitrarily.
	zero := int64(0)
	lan.V6[0].Preferred, lan.V6[1].Preferred = &zero, &zero
	check("2001:4860:4860::8844")
}

func TestDDNSMetadataAndReadback(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	a := section{".name": "one", ".type": "ddns", "enabled": "1", "provider": "cloudflare", "zone": strings.Repeat("a", 32), "record_id": strings.Repeat("b", 32), "secret": "test", "source": "mac6", "target": "02:11:22:33:44:55", "lookup": "lan", "host": "host.example", "compare_dns": "1", "first_delay": "25"}
	b := maps.Clone(a)
	b[".name"] = "two"
	for _, id := range []string{"", a["record_id"], "bad"} {
		b["record_id"] = id
		if _, err := parseSettings([]section{main, a, b}); err == nil {
			t.Fatal("accepted conflicting record", id)
		}
	}
	b["record_id"] = strings.Repeat("c", 32)
	cfg, err := parseSettings([]section{main, a, b})
	if err != nil || cfg.recordType(a) != "AAAA" {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	state := updateState{initial: true, due: time.Now().Add(time.Minute)}
	if g.runUpdate(t.Context(), a, state, &updateBatch{wanChanged: true}) != state {
		t.Fatal("WAN event bypassed first delay")
	}
	addr := netip.MustParseAddr("2606:4700:4700::42")
	key := "ip6/" + a["host"]
	batch := updateBatch{resolved: map[string][]netip.Addr{key: {netip.MustParseAddr("2606:4700:4700::1"), addr}}}
	if batch.dnsDrift(t.Context(), a["host"], addr) {
		t.Fatal("matching RRset changed")
	}
	batch.resolved[key] = []netip.Addr{}
	if !batch.dnsDrift(t.Context(), a["host"], addr) {
		t.Fatal("NODATA ignored")
	}
	batch.resolved[key] = nil
	if batch.dnsDrift(t.Context(), a["host"], addr) {
		t.Fatal("timeout caused a write")
	}
	original := apiClient
	t.Cleanup(func() { apiClient = original })
	writes := 0
	name := a["host"]
	apiClient = &http.Client{Transport: dnsTransport(func(r *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(r.URL.Path, "/"+a["record_id"]) {
			t.Fatal("wrong record")
		}
		w := httptest.NewRecorder()
		if r.Method == "GET" {
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": record{ID: a["record_id"], Type: "AAAA", Name: name}})
		} else {
			if r.Method != "PATCH" {
				t.Fatal(r.Method)
			}
			writes++
			io.WriteString(w, `{"success":true}`)
		}
		return w.Result(), nil
	})}
	api := cf{recordID: a["record_id"]}
	if err := api.update(t.Context(), a["host"], addr); err != nil {
		t.Fatal(err)
	}
	name = "another.example"
	if api.update(t.Context(), a["host"], addr) == nil || writes != 1 {
		t.Fatal("cross-host record write", writes)
	}
}

func TestNamedDNSAndOnlineFilter(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	s := section{".type": "ddns", ".name": "test", "enabled": "1", "source": "interface6", "lookup": "wan6 | @online", "user": "lab", "secret": "test", "provider": "dynu", "host": "lab.example"}
	if _, err := parseSettings([]section{main, s}); err == nil {
		t.Fatal("missing echo URL")
	}
	s["online_url"] = "https://echo.example/"
	if _, err := parseSettings([]section{main, s}); err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("2606:4700:4700::42")
	if u, err := dyndnsURL(s, addr); err != nil || !strings.HasPrefix(u, "https://api.dynu.com/") || !strings.Contains(u, "myip=no&myipv6=2606") {
		t.Fatal(u, err)
	}
	s["provider"] = "noip"
	s["endpoint"] = "https://old.example/"
	if u, err := dyndnsURL(s, addr); err != nil || !strings.HasPrefix(u, "https://dynupdate.no-ip.com/") || !strings.Contains(u, "myip=2606") {
		t.Fatal(u, err)
	}
}

func (f dnsTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDDNSDelegatedAddress(t *testing.T) {
	const response = `{
		"ipv6-address":[{"address":"fd12::1"}],
		"ipv6-prefix-assignment":[
			{"address":"2001:db8:1::","preferred":0,"local-address":{"address":"2001:db8:1::1"}},
			{"address":"2001:db8:2::","valid":0,"local-address":{"address":"2001:db8:2::1"}},
			{"address":"2001:db8:3::","local-address":{"address":"2001:db8:3::1","preferred":0}},
			{"address":"2001:db8:4::"},
			{"address":"2001:db8:5::","local-address":{"address":"2001:db8:5::1"}}
		] }`
	var data interfaceStatus
	if err := json.Unmarshal([]byte(response), &data); err != nil {
		t.Fatal(err)
	}
	if got := data.publicIPv6(); got.String() != "2001:db8:5::1" {
		t.Fatalf("unexpected LAN IPv6: %s", got)
	}
	data.Assignments = data.Assignments[:4]
	if got := data.publicIPv6(); got.IsValid() {
		t.Fatalf("published a prefix, ULA, or expired address: %s", got)
	}
	main := section{".name": "main", ".type": "global", "enabled": "1", "wan6": "uplink6"}
	rule := section{".name": "dns", ".type": "ddns", "enabled": "1", "provider": "cloudflare", "zone": strings.Repeat("a", 32), "secret": "test", "host": "peer.example", "source": "interface6", "lookup": "lan", "interval": "36"}
	other := section{".name": "peer", ".type": "stun", "enabled": "1", "proto": "tcp", "port": "15000", "target": "local", "dest": "9050", "server": "stun.example:3478"}
	txt := section{".name": "txt", ".type": "ddns", "enabled": "1", "provider": "cloudflare", "zone": rule["zone"], "secret": "test", "host": rule["host"], "source": "stun_txt", "mapping": "peer"}
	cfg, err := parseSettings([]section{main, rule, other, txt})
	if err != nil || cfg.wan6 != "uplink6" || cfg.recordType(rule) != "AAAA" || cfg.recordType(txt) != "TXT" {
		t.Fatalf("incorrect interface6 and co-located TXT configuration: %v", err)
	}
	txt["source"] = "wan6"
	if _, err := parseSettings([]section{main, rule, txt}); err == nil {
		t.Error("duplicate AAAA accepted")
	}
	for _, bad := range []string{"", "br-lan", "https://example.com", "lan.foo"} {
		rule["lookup"] = bad
		if _, err := parseSettings([]section{main, rule}); err == nil {
			t.Errorf("accepted invalid logical interface %q", bad)
		}
	}
}

func TestDDNSHostAndScriptSettings(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1", "wan6": "uplink6"}
	rule := section{".name": "dns", ".type": "ddns", "enabled": "1", "provider": "cloudflare", "zone": strings.Repeat("a", 32), "secret": "test", "host": "example.test"}
	for _, tc := range []struct{ source, lookup, target, script, interval, want string }{
		{"host6", "lan", "::42", "", "36", "AAAA"},
		{"host6", "lan", "FE80::a:b:c:d", "", "36", "AAAA"},
		{"host6", "uplink6", "::42", "", "60", ""},
		{"host6", "lan", "fe80::1", "", "60", ""},
		{"host6", "lan", "fe80::1:2:3:4:5", "", "60", ""},
		{"host6", "lan", "fe80::42%eth0", "", "60", ""},
		{"host6", "lan", "2001:db8::42", "", "60", ""},
		{"odhcpd6", "lan", "00:03:00:01:aa:bb:cc:dd:ee:ff", "", "30", "AAAA"},
		{"odhcpd6", "lan", "00x3", "", "60", ""},
		{"script4", "", "", "get_ip", "60", "A"},
		{"script6", "", "", "get_ip", "60", "AAAA"},
		{"script6", "", "", "../get_ip", "60", ""},
		{"script6", "", "", "get_ip", "30", ""},
	} {
		rule["source"], rule["lookup"], rule["target"], rule["script"], rule["interval"] = tc.source, tc.lookup, tc.target, tc.script, tc.interval
		cfg, err := parseSettings([]section{main, rule})
		if (tc.want == "") != (err != nil) || err == nil && cfg.recordType(rule) != tc.want {
			t.Errorf("source %+v: %v", tc, err)
		}
	}
}

func TestDDNSHostPrefixAndLease(t *testing.T) {
	var lan interfaceStatus
	if err := json.Unmarshal([]byte(`{"l3_device":"br-lan","ipv6-prefix-assignment":[
		{"mask":64,"preferred":0,"local-address":{"address":"2001:db8:1::1"}},
		{"mask":64,"local-address":{"address":"2001:db8:2::1"}}]}`), &lan); err != nil {
		t.Fatal(err)
	}
	var leases dhcpv6Leases
	if err := json.Unmarshal([]byte(`{"device":{"br-lan":{"leases":[
		{"duid":"00ff", "valid":100, "flags":["bound"], "ipv6-addr":[
		{"address":"fd00::5","preferred-lifetime":10,"valid-lifetime":20},
		{"address":"2001:db8:1::5","preferred-lifetime":0,"valid-lifetime":20},
		{"address":"2001:db8:2::5","preferred-lifetime":10,"valid-lifetime":20}]}]}}}`), &leases); err != nil {
		t.Fatal(err)
	}
	g := new(gateway)
	batch := updateBatch{interfaces: map[string]interfaceStatus{"lan": lan}, leases: &leases}
	check := func(source, target, want string) {
		t.Helper()
		result := g.lookupAddress(t.Context(), section{"source": source, "lookup": "lan", "target": target}, &batch)
		if result.err != nil || result.addr.String() != want {
			t.Errorf("%s %s: got %v, want %s", source, target, result, want)
		}
	}
	check("host6", "fe80::42", "2001:db8:2::42")
	check("host6", "::43", "2001:db8:2::43")
	check("host6", "::1", "invalid IP")
	check("interface6", "", "2001:db8:2::1")
	check("odhcpd6", "00:FF", "2001:db8:2::5")
	check("odhcpd6", "0011", "invalid IP")
	clear(batch.addresses)
	lan.Assignments[1].Local.Address = "2001:db8:3::1"
	leases.Device["br-lan"].Leases[0].Valid = 0
	check("host6", "fe80::42", "2001:db8:3::42")
	check("odhcpd6", "00:FF", "invalid IP")
	clear(batch.addresses)
	batch.interfaces["lan"] = interfaceStatus{}
	check("host6", "::42", "invalid IP")
}

func TestDDNSScript(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned lookup files on OpenWrt")
	}
	dir := t.TempDir()
	for _, tc := range []struct {
		name, body, want string
		v6               bool
	}{
		{"v4", "echo 1.1.1.1", "1.1.1.1", false},
		{"v6", "echo 2606:4700:4700::1111", "2606:4700:4700::1111", true},
		{"wrong", "echo 1.1.1.1", "", true},
		{"shared", "echo 100.64.1.2", "", false},
		{"local", "echo fe80::42", "", true},
		{"bad", "echo 1.1.1.1; exit 1", "", false},
		{"multi", "echo 1.1.1.1 8.8.8.8", "", false},
		{"huge", "echo 1.1.1.1; printf '%300s' x", "", false},
		{"writable", "echo 1.1.1.1", "", false},
		{"timeout", "sleep 20", "", false},
	} {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+tc.body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
		if tc.name == "writable" {
			if err := os.Chmod(path, 0777); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		got, err := scriptAddress(ctx, dir, tc.name, tc.v6)
		cancel()
		if (err == nil) != (tc.want != "") || got.IsValid() && got.String() != tc.want {
			t.Errorf("%s: %s %v", tc.name, got, err)
		}
		if tc.name == "timeout" && (err == nil || !strings.Contains(err.Error(), "超时")) {
			t.Error("timeout not reported")
		}
	}
	if err := os.Symlink(filepath.Join(dir, "v4"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := scriptAddress(t.Context(), dir, "link", false); err == nil {
		t.Error("symlink accepted")
	}
}

func TestCloudflareRecordSync(t *testing.T) {
	original := apiClient
	t.Cleanup(func() { apiClient = original })
	for _, tc := range []struct {
		kind, addr, records, write string
		reject                     bool
	}{
		{"A", "192.0.2.12", `[]`, "POST", false},
		{"AAAA", "2001:db8::10", `[{"id":"one","content":"2001:db8::5"}]`, "PATCH", false},
		{"A", "192.0.2.12", `[{"id":"one","content":"192.0.2.12"}]`, "", false},
		{"A", "192.0.2.12", `[{"id":"one"},{"id":"two"}]`, "", true},
	} {
		var write string
		apiClient = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			if req.Method == http.MethodGet {
				q := req.URL.Query()
				if q.Get("type") != tc.kind || q.Get("name") != "files.example" {
					t.Fatalf("wrong lookup %s", req.URL.RawQuery)
				}
				io.WriteString(w, `{"success":true,"result":`+tc.records+"}")
			} else {
				write = req.Method
				var data struct{ Content string }
				if err := json.NewDecoder(req.Body).Decode(&data); err != nil || data.Content != tc.addr {
					t.Fatalf("wrong update %v (%v)", data, err)
				}
				io.WriteString(w, `{"success":true}`)
			}
			return w.Result(), nil
		})}
		err := (cf{zone: "test"}).update(t.Context(), "files.example", netip.MustParseAddr(tc.addr))
		if write != tc.write || (err != nil) != tc.reject {
			t.Errorf("records %s, write %q, error %v", tc.records, write, err)
		}
	}
}

func TestCloudflareMappedTXT(t *testing.T) {
	original := apiClient
	t.Cleanup(func() { apiClient = original })
	const txt = "tcp://[2001:db8::1]:51000"
	for _, tc := range []struct {
		existing, method string
		reject           bool
	}{
		{"", "POST", false},
		{txt, "", false},
		{strconv.Quote(txt), "", false},
		{strconv.Quote("tcp://[2001:db8::1]:50000"), "PATCH", false},
		{"udp://[2001:db8::1]:50000", "", true},
		{"v=spf1 -all", "", true},
	} {
		var method string
		apiClient = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			if req.Method == "GET" {
				if req.URL.Query().Get("type") != "TXT" || req.URL.Query().Get("name") != "peer.example" {
					t.Fatalf("unexpected query %v", req.URL)
				}
				rows := []record{}
				if tc.existing != "" {
					rows = append(rows, record{ID: "one", Content: tc.existing})
				}
				json.NewEncoder(w).Encode(map[string]any{"success": true, "result": rows})
			} else {
				method = req.Method
				var payload map[string]any
				if json.NewDecoder(req.Body).Decode(&payload) != nil || payload["content"] != strconv.Quote(txt) || payload["proxied"] != nil {
					t.Fatalf("bad TXT payload %v", payload)
				}
				io.WriteString(w, `{"success":true}`)
			}
			return w.Result(), nil
		})}
		err := (cf{zone: "test"}).upsert(t.Context(), "peer.example", "TXT", strconv.Quote(txt))
		if method != tc.method || (err != nil) != tc.reject {
			t.Fatalf("existing %q: method=%q, err=%v", tc.existing, method, err)
		}
	}
}

func TestMappedPortChangesAndRetries(t *testing.T) {
	var ports []int
	original := apiClient
	t.Cleanup(func() { apiClient = original })
	apiClient = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet && req.URL.Path == "/api/v2/app/preferences" {
			w := httptest.NewRecorder()
			json.NewEncoder(w).Encode(map[string]int{"listen_port": ports[len(ports)-1]})
			return w.Result(), nil
		}
		var fields map[string]int
		if req.Method != "POST" || req.URL.Path != "/api/v2/app/setPreferences" || json.Unmarshal([]byte(req.FormValue("json")), &fields) != nil {
			t.Fatalf("invalid qBittorrent request %v", req.URL)
		}
		ports = append(ports, fields["listen_port"])
		w := httptest.NewRecorder()
		switch len(ports) {
		case 1:
			w.WriteHeader(503)
		case 2:
			io.WriteString(w, "<html>Login</html>")
		}
		return w.Result(), nil
	})}
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	stun := section{".name": "bt", ".type": "stun", "enabled": "1", "port": "15000", "proto": "tcp", "server": "stun.example:3478", "target": "192.168.50.2", "dest": "mapped", "endpoint": "http://192.168.50.2:8080/api/v2/app/setPreferences"}
	cfg, err := parseSettings([]section{main, stun})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	group := g.routes[ipv4]
	wan := uplink{"eth0", netip.MustParseAddr("192.0.2.3")}
	for i, port := range []uint16{50000, 50000, 50000, 50000, 50001, 50001} {
		active := map[string]observation{"bt": {mapped: netip.AddrPortFrom(wan.addr, port)}}
		group.report(wan, active, nil, g.changed)
		batch := group.entries(wan, active)
		if !strings.Contains(batch, "15000 : 192.168.50.2 . "+strconv.Itoa(int(port))) {
			t.Fatalf("DNAT did not follow port: %s", batch)
		}
		if err := g.updateQB(t.Context(), stun, g.mapping("bt")); (err != nil) != (i < 2) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if len(ports) != 4 || ports[0] != 50000 || ports[3] != 50001 {
		t.Fatalf("unexpected qBittorrent updates %v", ports)
	}
	state := g.published["bt"]
	state.at = time.Now().Add(-2 * time.Hour)
	g.published["bt"] = state
	if err := g.updateQB(t.Context(), stun, g.mapping("bt")); err != nil || len(ports) != 5 {
		t.Fatal("failed to reapply stale port")
	}
}

func TestDDNSBatchLookups(t *testing.T) {
	original := lookupClients
	t.Cleanup(func() { lookupClients = original })
	lookupClients = make(map[string]*http.Client)
	calls := 0
	for source, ip := range map[string]string{"https4": "1.1.1.1", "https6": "2606:4700:4700::1111"} {
		lookupClients[source] = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			w := httptest.NewRecorder()
			if req.URL.Path == "/fail" {
				w.WriteHeader(503)
			} else {
				io.WriteString(w, ip)
			}
			return w.Result(), nil
		})}
	}
	g, err := prepare(&settings{})
	if err != nil {
		t.Fatal(err)
	}
	batch := updateBatch{started: time.Now()}
	for _, tc := range []struct{ name, source, path, ip string }{
		{"first", "https4", "/ip", "1.1.1.1"}, {"second", "https4", "/ip", "1.1.1.1"},
		{"v6", "https6", "/ip", "2606:4700:4700::1111"}, {"other", "https4", "/other", "1.1.1.1"},
		{"failed", "https4", "/fail", ""}, {"failed2", "https4", "/fail", ""},
	} {
		s := section{".type": "ddns", ".name": tc.name, "source": tc.source, "lookup": "https://example.com" + tc.path}
		if tc.ip != "" {
			g.published[tc.name] = observation{mapped: netip.AddrPortFrom(netip.MustParseAddr(tc.ip), 0), at: batch.started}
		}
		state := g.runUpdate(t.Context(), s, updateState{}, &batch)
		if tc.ip == "" {
			if !strings.Contains(g.notes[tc.name], "等待有效地址") || state.due.Before(batch.started.Add(time.Minute)) {
				t.Fatalf("missing lookup backoff for %s", tc.name)
			}
		} else if !state.due.Equal(batch.started.Add(5*time.Minute)) || !strings.Contains(g.notes[tc.name], tc.ip) {
			t.Fatalf("wrong address or deadline for %s: %s", tc.name, g.notes[tc.name])
		}
	}
	if calls != 4 {
		t.Fatalf("got %d lookups, want one per family and URL", calls)
	}
}

func TestManualDNSQueueAndRetry(t *testing.T) {
	rule := section{".name": "lab", ".type": "ddns", "source": "stun", "mapping": "map4", "provider": "cloudflare", "secret": "!"}
	mapping := section{".name": "map4", ".type": "stun"}
	c := &settings{enabled: true, byName: map[string]section{"lab": rule, "map4": mapping, "other": {".type": "ddns"}}, all: []section{mapping, rule}}
	g, err := prepare(c)
	if err != nil {
		t.Fatal(err)
	}
	g.manualDNS = make(chan manualRequest, 1)
	g.manualChanged = make(chan struct{}, 1)
	for _, invalid := range []manualRequest{{"sync", "missing"}, {"sync", "map4"}, {"sync", "bad name"}, {"delete", "lab"}} {
		if g.enqueueManual(invalid) == "" {
			t.Fatalf("accepted invalid request %+v", invalid)
		}
	}
	status := func(want string) {
		t.Helper()
		select {
		case <-g.manualChanged:
		default:
			t.Fatal("missing status wakeup")
		}
		var data struct {
			Actions map[string]string `json:"dns_actions"`
		}
		if err := json.Unmarshal(g.status(""), &data); err != nil || !strings.Contains(data.Actions["lab"], want) {
			t.Fatalf("missing %q in status: %v %v", want, data.Actions, err)
		}
	}
	if problem := g.enqueueManual(manualRequest{"preview", "lab"}); problem != "" {
		t.Fatal(problem)
	}
	status("正在处理")
	if !strings.Contains(g.enqueueManual(manualRequest{"sync", "other"}), "队列已满") || g.manualResults["other"] != "" {
		t.Fatal("a full queue must not mark a rejected task as pending")
	}
	preview := <-g.manualDNS
	sync := manualRequest{"sync", "lab"}
	if !strings.Contains(g.enqueueManual(sync), "已有手动任务") {
		t.Fatal("duplicate accepted during preview")
	}
	addr := netip.MustParseAddrPort("1.1.1.1:12345")
	g.routes[ipv4].mappings = map[string]netip.AddrPort{"map4": addr}
	last := observation{mapped: netip.AddrPortFrom(addr.Addr(), 0), at: time.Now()}
	g.published["lab"] = last
	initial := updateState{due: time.Now().Add(time.Hour), attempted: addr}
	states := []updateState{initial}
	records := []section{rule}
	g.runDNSRequest(t.Context(), preview, records, states)
	status("取址试跑 · 1.1.1.1")
	if states[0] != initial || g.published["lab"] != last || g.notes["lab"] != "" {
		t.Fatal("preview changed the schedule or provider state")
	}
	if problem := g.enqueueManual(sync); problem != "" {
		t.Fatal(problem)
	}
	status("正在处理")
	start := time.Now()
	g.runDNSRequest(t.Context(), <-g.manualDNS, records, states)
	status("手动同步 · 凭据名无效 · 等待重试")
	if states[0].due.Before(start.Add(time.Minute)) || states[0].due.After(time.Now().Add(time.Minute)) {
		t.Fatal("missing retry after forced sync error")
	}
	states[0].due = time.Time{}
	g.runUpdate(t.Context(), rule, states[0], &updateBatch{started: time.Now()})
	if !strings.Contains(g.notes["lab"], "等待重试") || len(g.published) != 0 {
		t.Fatal("a failed sync reused the previous success on retry")
	}
}

func TestDNSHTTPSFallback(t *testing.T) {
	original := lookupClients["https4"]
	t.Cleanup(func() { lookupClients["https4"] = original })
	var paths []string
	lookupClients["https4"] = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
		paths = append(paths, req.URL.Path)
		w := httptest.NewRecorder()
		switch req.URL.Path {
		case "/first":
			w.WriteHeader(503)
		case "/private":
			io.WriteString(w, "100.64.1.2")
		case "/wrong":
			io.WriteString(w, "2606:4700:4700::1111")
		case "/ok":
			io.WriteString(w, "1.1.1.1")
		}
		return w.Result(), nil
	})}
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	rule := section{".name": "fallback", ".type": "ddns", "enabled": "1", "provider": "cloudflare", "zone": strings.Repeat("a", 32), "secret": "test", "host": "example.test", "source": "https4", "lookup": "https://test/first https://test/private https://test/wrong https://test/ok https://test/unused"}
	if _, err := parseSettings([]section{main, rule}); err != nil {
		t.Fatal(err)
	}
	var g gateway
	_, value, err := g.dnsValue(t.Context(), rule, netip.AddrPort{}, &updateBatch{})
	if err != nil || value != "1.1.1.1" || strings.Join(paths, ",") != "/first,/private,/wrong,/ok" {
		t.Fatal(value, err, paths)
	}
	for _, invalid := range []string{"", "https://test/ok http://test/plain", rule["lookup"] + " https://test/extra"} {
		rule["lookup"] = invalid
		if _, err := parseSettings([]section{main, rule}); err == nil {
			t.Fatalf("invalid lookup list %q", invalid)
		}
	}
}

func TestDNSRejectsNonPublicBeforeProvider(t *testing.T) {
	g, err := prepare(&settings{wan: "wan", wan6: "wan6"})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"10.0.0.1", "192.168.50.5", "100.64.0.1", "100.127.255.255", "192.0.2.10", "fd12::4", "2001:db8::10"} {
		a := netip.MustParseAddr(raw)
		wan, https := "wan", "https4"
		if a.Is6() {
			wan, https = "wan6", "https6"
		}
		for _, source := range []string{wan, https, "stun", "stun_txt"} {
			s := section{".name": "dns", "source": source, "provider": "cloudflare"}
			batch := updateBatch{addresses: map[addressSource]addressResult{{source: source}: {addr: a}}}
			g.published[s.id()] = observation{mapped: netip.MustParseAddrPort("1.1.1.1:0"), at: time.Now()}
			err := g.updateDNS(t.Context(), s, netip.AddrPortFrom(a, 45123), &batch)
			if err == nil || !strings.Contains(err.Error(), "暂停公网 DNS") || len(g.published) != 0 {
				t.Errorf("%s accepted %s or reached credentials: %v", source, raw, err)
			}
		}
	}
}

func TestDNSFollowsAppliedForward(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	forward := section{".name": "lanhost", ".type": "forward", "enabled": "1", "family": ipv6, "proto": "tcp", "lookup": "lan", "target": "::1001", "port": "8443"}
	rule := section{".name": "linked", ".type": "ddns", "enabled": "1", "provider": "cloudflare", "zone": strings.Repeat("a", 32), "secret": "test", "host": "example.test", "source": "forward6", "mapping": "lanhost", "interval": "30"}
	host := section{".name": "fixed", ".type": "ddns", "enabled": "1", "provider": "cloudflare", "zone": rule["zone"], "secret": "test", "host": "other.test", "source": "host6", "lookup": "lan", "target": "fe80::0:1001"}
	if _, err := parseSettings([]section{main, rule}); err == nil {
		t.Fatal("missing forward accepted")
	}
	cfg, err := parseSettings([]section{main, forward, rule, host})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := g.routes[ipv6]
	r.lookups["wan6"] = interfaceStatus{Device: "wan0"}
	lan := interfaceStatus{Device: "lan0", V6: []interfaceAddress{{Address: "2606:4700:4700::1111", Mask: 64}}}
	r.lookups["lan"] = lan
	check := func(s section, want string) {
		t.Helper()
		batch := updateBatch{interfaces: map[string]interfaceStatus{"lan": lan}}
		addr, value, err := g.dnsValue(t.Context(), s, g.dnsEndpoint(s), &batch)
		if value != want || addr.Port() != 0 || (err == nil) != (want != "") {
			t.Fatalf("%s expected %q, got %q %v", s.id(), want, value, err)
		}
	}
	check(rule, "")
	check(host, "")
	r.report(uplink{}, nil, nil, g.changed)
	if len(g.changed) == 0 {
		t.Fatal("forward change did not wake DNS")
	}
	check(rule, "2606:4700:4700::1001")
	check(host, "2606:4700:4700::1001")
	lan.V6[0].Address = "2001:4860:4860::8888"
	check(host, "")
	r.report(uplink{}, nil, io.ErrClosedPipe, g.changed)
	check(rule, "")
	check(host, "")
	r.report(uplink{}, nil, nil, g.changed)
	updated := strings.TrimSuffix(lan.V6[0].Address, "8888") + "1001"
	check(rule, updated)
	check(host, updated)
}

func TestDNSInterfaceAndAmbiguousLease(t *testing.T) {
	var leases dhcpv6Leases
	if err := json.Unmarshal([]byte(`{"device":{"lan0":{"leases":[{"duid":"00:ff","valid":10,"flags":["bound"],"ipv6-addr":[{"address":"2606:4700:4700::1111","preferred-lifetime":10,"valid-lifetime":20},{"address":"2606:4700:4700::1001","preferred-lifetime":10,"valid-lifetime":20}]}]}}}`), &leases); err != nil {
		t.Fatal(err)
	}
	lan := interfaceStatus{Device: "lan0", V4: []interfaceAddress{{Address: "100.64.0.2"}, {Address: "1.1.1.1"}}}
	batch := updateBatch{interfaces: map[string]interfaceStatus{"lan": lan}, leases: &leases}
	g := new(gateway)
	res := g.lookupAddress(t.Context(), section{"source": "interface4", "lookup": "lan"}, &batch)
	if res.addr.String() != "1.1.1.1" {
		t.Fatal(res)
	}
	res = g.lookupAddress(t.Context(), section{"source": "odhcpd6", "lookup": "lan", "target": "00FF"}, &batch)
	if res.err == nil || res.addr.IsValid() {
		t.Fatal("ambiguous lease selected")
	}
}

func TestDNSInterfaceFilters(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	rule := section{".name": "address", ".type": "ddns", "enabled": "1", "provider": "cloudflare", "zone": strings.Repeat("a", 32), "secret": "test", "host": "lab.example"}
	zero := int64(0)
	status := interfaceStatus{
		V4: []interfaceAddress{{Address: "100.64.4.1"}, {Address: "8.8.4.4", Valid: &zero}, {Address: "1.1.1.1"}, {Address: "1.1.1.1"}, {Address: "8.8.8.8"}},
		V6: []interfaceAddress{{Address: "fd12::1"}, {Address: "2606:4700:4700::1001", Preferred: &zero}, {Address: "2606:4700:4700::1111"}, {Address: "2606:4700:4700::ab"}},
	}
	batch := updateBatch{interfaces: map[string]interfaceStatus{"wan": status}}
	for _, tc := range []struct{ source, filter, want string }{
		{"interface4", "2", "8.8.8.8"}, {"interface4", "^1.1.", "1.1.1.1"}, {"interface4", "3", ""},
		{"interface4", "@unique", ""}, {"interface4", "@min", "1.1.1.1"}, {"interface4", "@max", "8.8.8.8"},
		{"interface6", "2", "2606:4700:4700::ab"}, {"interface6", "*AB", "2606:4700:4700::ab"},
		{"interface6", "^2606:.*1$", "2606:4700:4700::1111"}, {"interface6", "*ff", ""},
	} {
		rule["source"], rule["lookup"] = tc.source, "wan | "+tc.filter
		cfg, err := parseSettings([]section{main, rule})
		if err != nil {
			t.Fatal(err)
		}
		g := gateway{config: cfg}
		_, got, err := g.dnsValue(t.Context(), rule, netip.AddrPort{}, &batch)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%+v got %q, %v", tc, got, err)
		}
	}
	for _, bad := range []string{"0", "65536", "", "^", "*", "[", "*gg", "1 2", strings.Repeat("a", 129)} {
		rule["lookup"] = "wan | " + bad
		if _, err := parseSettings([]section{main, rule}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCloudflareMetadataChanges(t *testing.T) {
	old := apiClient
	t.Cleanup(func() { apiClient = old })
	var writes []string
	apiClient = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		if req.Method == "GET" {
			io.WriteString(w, `{"success":true,"result":[{"id":"one","content":"1.1.1.1","ttl":120,"proxied":false}]}`)
		} else {
			b, _ := io.ReadAll(req.Body)
			writes = append(writes, string(b))
			io.WriteString(w, `{"success":true}`)
		}
		return w.Result(), nil
	})}
	for _, api := range []cf{{}, {ttl: 120}, {ttl: 300}, {proxied: "1"}} {
		if err := api.update(t.Context(), "disk.example", netip.MustParseAddr("1.1.1.1")); err != nil {
			t.Fatal(err)
		}
	}
	if len(writes) != 2 || writes[0] != `{"ttl":300}` || writes[1] != `{"proxied":true,"ttl":1}` {
		t.Fatal(writes)
	}
}

func TestDNSCallbackAndForceInterval(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	rule := section{".type": "ddns", ".name": "api", "enabled": "1", "source": "interface4", "lookup": "wan", "host": "lab.example", "provider": "callback", "endpoint": "https://api.example/{type}?name={host}&ip={value}", "success": "accepted", "force_interval": "60"}
	cfg, err := parseSettings([]section{main, rule})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	batch := updateBatch{started: time.Now(), interfaces: map[string]interfaceStatus{"wan": {V4: []interfaceAddress{{Address: "1.1.1.1"}}}}}
	old := apiClient
	t.Cleanup(func() { apiClient = old })
	calls := 0
	apiClient = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.RequestURI() != "/A?name=lab.example&ip=1.1.1.1" {
			t.Fatal(req.URL)
		}
		w := httptest.NewRecorder()
		if calls > 1 {
			io.WriteString(w, "accepted")
		}
		return w.Result(), nil
	})}
	state := g.runUpdate(t.Context(), rule, updateState{}, &batch)
	if g.published["api"].mapped.IsValid() || !strings.Contains(g.notes["api"], "未匹配") {
		t.Fatal("HTTP 200 without acknowledgement was accepted")
	}
	state.due = time.Time{}
	state = g.runUpdate(t.Context(), rule, state, &batch)
	if calls != 2 || !state.due.Equal(g.published["api"].at.Add(time.Minute)) {
		t.Fatal(state)
	}
}

func TestDNSCallbackRetryBudget(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	rule := section{
		".type": "ddns", ".name": "api", "enabled": "1", "source": "interface4", "lookup": "wan",
		"host": "lab.example", "provider": "callback", "endpoint": "https://api.example/{value}",
		"timeout": "2", "retries": "1", "retry_interval": "3", "interval": "300",
	}
	cfg, err := parseSettings([]section{main, rule})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	batch := updateBatch{started: time.Now(), interfaces: map[string]interfaceStatus{"wan": {V4: []interfaceAddress{{Address: "1.1.1.1"}}}}}
	old := apiClient
	t.Cleanup(func() { apiClient = old })
	calls := 0
	apiClient = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		deadline, ok := req.Context().Deadline()
		if !ok || time.Until(deadline) > 2*time.Second || time.Until(deadline) < time.Second {
			t.Fatal("wrong request timeout")
		}
		w := httptest.NewRecorder()
		if calls < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return w.Result(), nil
	})}
	state := g.runUpdate(t.Context(), rule, updateState{}, &batch)
	if state.failures != 1 || time.Until(state.due).Round(time.Second) != 3*time.Second {
		t.Fatal(state)
	}
	state.due = time.Time{}
	state = g.runUpdate(t.Context(), rule, state, &batch)
	if state.failures != 0 || time.Until(state.due).Round(time.Second) != 5*time.Minute || !strings.Contains(g.notes["api"], "上限") {
		t.Fatal(state, g.notes)
	}
	g.runUpdate(t.Context(), rule, state, &batch)
	if calls != 2 {
		t.Fatal("retried past limit")
	}
	batch.forceDNS = true
	g.runUpdate(t.Context(), rule, state, &batch)
	if calls != 3 || !g.published["api"].mapped.IsValid() {
		t.Fatal("forced sync did not recover")
	}
}

func TestHTTPSAddressFamily(t *testing.T) {
	for _, test := range []struct{ source, network, bind string }{
		{"https4", "tcp4", "127.0.0.1:0"},
		{"https6", "tcp6", "[::1]:0"},
	} {
		l, err := net.Listen(test.network, test.bind)
		if err != nil {
			t.Fatal(err)
		}
		port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
		client := lookupClients[test.source]
		dial := client.Transport.(*http.Transport).DialContext
		conn, err := dial(t.Context(), "tcp", net.JoinHostPort("localhost", port))
		l.Close()
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if conn.RemoteAddr().String() != l.Addr().String() {
			t.Errorf("wrong address for %s: %v", test.source, conn.RemoteAddr())
		}
	}
}

func TestQBReadbackRetry(t *testing.T) {
	original := apiClient
	t.Cleanup(func() { apiClient = original })
	writes, reads := 0, 0
	apiClient = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		switch req.Method + " " + req.URL.Path {
		case "POST /base/api/v2/app/setPreferences":
			writes++
			io.WriteString(w, "Ok.")
		case "GET /base/api/v2/app/preferences":
			if req.Header.Get("Origin") != "https://qb.example" {
				t.Fatal("missing Origin")
			}
			reads++
			switch reads {
			case 1:
				w.WriteHeader(503)
			case 2:
				io.WriteString(w, `{"private":"fixture"}`)
			case 3:
				io.WriteString(w, `{"listen_port":43210}`)
			default:
				io.WriteString(w, `{"listen_port":50001}`)
			}
		default:
			t.Fatal(req.Method, req.URL.Path)
		}
		return w.Result(), nil
	})}
	s := section{".name": "bt", "endpoint": "https://qb.example/base/api/v2/app/setPreferences"}
	g := &gateway{published: map[string]observation{}, notes: map[string]string{}}
	mapped := netip.MustParseAddrPort("192.0.2.1:50001")
	for i := 0; i < 3; i++ {
		err := g.updateQB(t.Context(), s, mapped)
		if err == nil || strings.Contains(err.Error(), "fixture") || len(g.published) != 0 || writes != 1 {
			t.Fatal(i, err, writes, g.published)
		}
	}
	if err := g.updateQB(t.Context(), s, mapped); err != nil || g.published["bt"].mapped != mapped || writes != 2 || reads != 4 {
		t.Fatal(err, reads, writes)
	}
}

func TestDNSDestinationConflicts(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	a := section{".type": "ddns", ".name": "a", "enabled": "1", "host": "svc.lab.example", "domain": "lab.example", "secret": "fixture", "source": "wan6"}
	b := maps.Clone(a)
	b[".name"], b["source"], b["lookup"] = "b", "interface6", "lan"
	rows := []section{main, a, b}
	check := func(conflict bool) {
		t.Helper()
		_, err := parseSettings(rows)
		if conflict && (err == nil || !strings.Contains(err.Error(), "重复写入")) || !conflict && err != nil {
			t.Fatal(a["provider"], b["provider"], b["line"], err)
		}
	}
	for provider, adapter := range dnsAdapters {
		a["provider"], b["provider"], b["line"] = provider, provider, adapter.defaultLine
		check(true)
	}
	a["provider"], b["provider"], b["line"] = "alidns", "alidns", "default"
	check(true)
	a["provider"], b["provider"], b["line"] = "dnspod", tencentV3, "默认"
	check(true)
	cfg, err := parseConfig(rows, false)
	if err != nil || len(cfg.dnsConflicts) != 2 {
		t.Fatal("upgrade", err)
	}
	g := &gateway{config: cfg}
	for _, rule := range []section{a, b} {
		err = g.updateDNS(t.Context(), rule, netip.AddrPort{}, nil)
		if err == nil || !strings.Contains(err.Error(), "重复写入") {
			t.Fatal("runtime write was not blocked", err)
		}
	}
	for key, value := range map[string]string{"secret": "other", "enabled": "0", "host": "other.lab.example", "line": "电信", "source": "wan"} {
		saved := b[key]
		b[key] = value
		check(false)
		b[key] = saved
	}
	for _, rule := range []section{a, b} {
		rule["provider"], rule["provider_script"], rule["secret"], rule["domain"] = "script", "sync", "", ""
	}
	check(false)
}

func TestDNSRecordLabelLimit(t *testing.T) {
	r := section{"source": "stun_txt", "host": "_" + strings.Repeat("x", 63) + ".example"}
	if validRecordName(r) {
		t.Fatal("64 byte label")
	}
	r["host"] = "_" + strings.Repeat("x", 62) + ".example"
	if !validRecordName(r) {
		t.Fatal("63 byte label")
	}
}
