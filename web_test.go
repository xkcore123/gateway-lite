package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func TestWebSocketWithSiteAuthentication(t *testing.T) {
	backend := httptest.NewServer(websocket.Handler(func(ws *websocket.Conn) {
		if ws.Request().Header.Get("Authorization") != "" {
			t.Error("gateway login forwarded to upstream")
		}
		var message string
		if err := websocket.Message.Receive(ws, &message); err == nil {
			websocket.Message.Send(ws, "echo:"+message)
		}
	}))
	defer backend.Close()
	proxy, resource, err := (&gateway{}).siteHandler(section{
		"action": "proxy", "upstream": backend.URL, "header_timeout": "2", "response_headers": "X-Test: yes",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resource.Close()
	front := httptest.NewServer(requireBasic(proxy, sha256.Sum256([]byte("lab:sample"))))
	defer front.Close()
	resp, err := front.Client().Get(front.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatal(resp.StatusCode)
	}
	config, err := websocket.NewConfig("ws"+strings.TrimPrefix(front.URL, "http")+"/ws", front.URL)
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRequest("GET", front.URL, nil)
	login.SetBasicAuth("lab", "sample")
	config.Header = login.Header
	ws, err := websocket.DialConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.SetDeadline(time.Now().Add(3 * time.Second))
	if err := websocket.Message.Send(ws, "hello"); err != nil {
		t.Fatal(err)
	}
	var reply string
	if err := websocket.Message.Receive(ws, &reply); err != nil || reply != "echo:hello" {
		t.Fatal(reply, err)
	}
}

func TestTLSLiteralWithoutSNI(t *testing.T) {
	seed := httptest.NewTLSServer(nil)
	defer seed.Close()
	cert := &certificate{}
	cert.pair.Store(&seed.TLS.Certificates[0])
	pool := x509.NewCertPool()
	pool.AddCert(seed.Certificate())
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			sock, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
			l := &listener{socket: sock, tls: true}
			l.table.Store(&webTable{hosts: hosts{host: {handler: ok, cert: cert}, "other.example": {handler: ok, cert: cert}}, gateway: &gateway{webCounters: &webCounters{}}, tls: true})
			l.server = &http.Server{Handler: l, TLSConfig: &tls.Config{GetCertificate: l.getCert}}
			go l.serve()
			defer l.close()
			client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 4 * time.Second}
			defer client.CloseIdleConnections()
			for name, want := range map[string]int{sock.Addr().String(): 204, "other.example": 421} {
				req, err := http.NewRequest("GET", "https://"+sock.Addr().String()+"/", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Host = name
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != want {
					t.Fatalf("host %s, status %d, expected %d", name, resp.StatusCode, want)
				}
			}
		})
	}
}

func TestSiteFamiliesAndWebForward(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	v4 := section{".name": "v4", ".type": "site", "enabled": "1", "family": "ipv4", "host": "docs.example", "port": "18080", "action": "redirect", "upstream": "http://[fd00::10]:8080"}
	v6 := section{".name": "v6", ".type": "site", "enabled": "1", "family": "ipv6", "host": "docs.example", "port": "18080", "action": "redirect", "upstream": "http://192.168.50.2:8080"}
	forward := section{".name": "f6", ".type": "forward", "enabled": "1", "family": "ipv6", "proto": "tcp", "port": "18080", "target": "web", "dest": "18080"}
	cfg, err := parseSettings([]section{main, v4, v6, forward})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.retireWebTables()
	for _, site := range []section{v4, v6} {
		l := &listener{}
		l.table.Store(g.sites[webEndpoint{site["family"], 18080}])
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = "docs.example:18080"
		response := httptest.NewRecorder()
		l.ServeHTTP(response, req)
		if response.Code != 307 || response.Header().Get("Location") != site["upstream"] {
			t.Fatalf("wrong family on %s: %d %v", site.id(), response.Code, response.Header())
		}
	}
	batch := g.routes[ipv6].entries(uplink{"wan", netip.MustParseAddr("2001:db8::1")}, nil)
	if !strings.Contains(batch, "add element inet fw4 qd6_web") || strings.Contains(batch, "add element inet fw4 qd6_tcp") {
		t.Fatalf("direct Web forward should use only an input allowance: %s", batch)
	}
	if _, err := parseSettings([]section{main, v4, forward}); err == nil {
		t.Fatal("IPv6 forward cannot reference IPv4-only listener")
	}
	delete(v4, "family")
	if _, err := parseSettings([]section{main, v4, v6}); err == nil {
		t.Fatal("legacy dual-stack site should conflict with IPv6 site on the same host and port")
	}
	if _, err := parseSettings([]section{main, v4, forward}); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"[2001:db8::1]:18080", "[2001:db8::1]", "2001:db8:0:0:0:0:0:1"} {
		if normalizedHost(raw) != "2001:db8::1" {
			t.Errorf("invalid normalized IPv6 host: %v", raw)
		}
	}
}

func TestWebIPv6DelegatedAddress(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	site := section{".name": "files", ".type": "site", "enabled": "1", "family": ipv6, "port": "8443", "host": "files.example", "action": "proxy", "upstream": "http://192.168.51.2"}
	rule := section{".name": "public", ".type": "forward", "enabled": "1", "family": ipv6, "proto": "tcp", "port": "8443", "target": "web", "dest": "8443", "lookup": "lan"}
	cfg, err := parseSettings([]section{main, site, rule})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.retireWebTables()
	r := g.routes[ipv6]
	wan := uplink{"eth1", netip.MustParseAddr("2001:db8:1::1")}
	check := &publicCheck{rule: rule}
	r.setChecks([]*publicCheck{check})
	for _, ip := range []string{"2001:db8:2::1", "2001:db8:3::1", ""} {
		addr, _ := netip.ParseAddr(ip)
		r.lookups["lan"] = interfaceStatus{V6: []interfaceAddress{{Address: ip}}}
		batch := r.entries(wan, nil)
		r.report(wan, nil, nil, nil)
		if !addr.IsValid() {
			if strings.Contains(batch, "add element") || check.target.IsValid() {
				t.Fatal("Web input remained open after loss of the delegated address")
			}
			continue
		}
		want := `qd6_web { "eth1" . ` + ip + " . 8443 . " + ip + " . 8443 }"
		if !strings.Contains(batch, want) || strings.Contains(batch, wan.addr.String()) || check.target != netip.AddrPortFrom(addr, 8443) {
			t.Fatalf("incorrect web address or probe: %v %s", check.target, batch)
		}
	}
}

func TestACMESiteCoverage(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	cert := section{".name": "wild", ".type": "cert", "enabled": "1", "mode": "acme", "zone": strings.Repeat("a", 32), "email": "me@example.com", "secret": "cf", "agree": "1"}
	site := section{".name": "site", ".type": "site", "enabled": "1", "port": "443", "cert": "wild", "action": "redirect", "upstream": "https://example.net"}
	for _, tc := range []struct {
		domain, host string
		valid        bool
	}{
		{"*.example.com", "nas.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "one.two.example.com", false},
		{"example.com", "example.com", true},
		{"example.com", "nas.example.com", false},
		{"example.com *.example.com", "example.com", true},
		{"*.example.com example.com", "nas.example.com", true},
		{"example.com *.example.com", "one.two.example.com", false},
		{"example.com *.example.net", "example.com", false},
		{"example.com example.com", "example.com", false},
		{"*.example.com *.example.com", "nas.example.com", false},
		{"example.com *.example.com other.example.com", "nas.example.com", false},
	} {
		cert["host"], site["host"] = tc.domain, tc.host
		if _, err := parseSettings([]section{main, site, cert}); (err == nil) != tc.valid {
			t.Errorf("%s for %s: %v", tc.domain, tc.host, err)
		}
	}
	names := []string{"example.com", "*.example.com"}
	leaf := &x509.Certificate{DNSNames: []string{"*.example.com"}}
	if hasRequestedNames(leaf, names) {
		t.Fatal("missing apex must trigger a new order even when wildcard is valid")
	}
	leaf.DNSNames = []string{"*.example.com", "example.com"}
	if !hasRequestedNames(leaf, names) {
		t.Fatal("reordered SANs must not trigger renewal")
	}
}

func TestACMEExpansionKeepsExistingSites(t *testing.T) {
	wildcard := &tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{"*.example.com"}}}
	shared := &certificate{partial: wildcard}
	l := &listener{}
	l.table.Store(&webTable{hosts: hosts{
		"example.com":     {cert: shared},
		"nas.example.com": {cert: shared},
	}})
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	check := func(name string, want *tls.Certificate) {
		t.Helper()
		got, err := l.getCert(&tls.ClientHelloInfo{ServerName: name, Conn: server})
		if got != want || (err == nil) != (want != nil) {
			t.Fatalf("unexpected certificate for %s: got %p, want %p, error %v", name, got, want, err)
		}
	}
	check("nas.example.com", wildcard)
	check("example.com", nil)
	check("unused.example.com", nil)
	combined := &tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{"example.com", "*.example.com"}}}
	shared.pair.Store(combined)
	check("example.com", combined)
	check("nas.example.com", combined)
}

func TestReloadPreservesActivePolicy(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	build := func(previous *gateway, hits string) *gateway {
		waf := section{".name": "filter", ".type": "waf", "enabled": "1", "hits": hits, "path": "^/private"}
		cfg, err := parseSettings([]section{main, waf})
		if err != nil {
			t.Fatal(err)
		}
		g, err := prepareReload(cfg, previous)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	old := build(nil, "1")
	ip := netip.MustParseAddr("2001:db8::10")
	old.policies["filter"].check(ip, 1000, true)
	next := build(old, "1")
	old.blocked.Add(1) // A request that finished after the table swap.
	if next.blocked.Load() != 1 || next.policies["filter"].check(ip, 1001, false) != "临时封禁" {
		t.Fatal("reload lost in-flight counters or an active ban")
	}
	if changed := build(next, "2"); changed.policies["filter"].check(ip, 1002, false) != "" {
		t.Fatal("changed policy retained the old ban")
	}
}

func TestWebUpstreamRotation(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Method+" "+r.Host+" "+r.URL.RequestURI())
	}))
	defer backend.Close()
	s := section{"action": "proxy", "upstream": backend.URL + "/a | " + backend.URL + "/b", "preserve": "1"}
	h, _, err := (&gateway{}).siteHandler(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/a", "/b", "/a"} {
		r := httptest.NewRequest("POST", "/api/items?n=1", nil)
		r.Host = "site.example"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || w.Body.String() != "POST site.example "+path+"/api/items?n=1" {
			t.Fatalf("unexpected upstream response: %d %s", w.Code, w.Body.String())
		}
	}
	s["action"] = "redirect"
	if validateWebAction(s) == nil {
		t.Fatal("redirect accepted more than one target")
	}
	s["action"] = "proxy"
	s["upstream"] = "http://example.test/old path"
	if err := validateWebAction(s); err != nil {
		t.Fatal(err)
	}
	s["upstream"] = backend.URL + " | ftp://invalid.test"
	if validateWebAction(s) == nil {
		t.Fatal("invalid second target accepted")
	}
}

func TestStaticChildPath(t *testing.T) {
	h := staticChild("/docs", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.URL.RequestURI())
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/docs?q=1", nil))
	if w.Code != 301 || w.Header().Get("Location") != "/docs/?q=1" {
		t.Fatal("missing trailing slash for static child", w.Header())
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/docs/assets/icon.png?q=1", nil))
	if w.Body.String() != "/assets/icon.png?q=1" {
		t.Fatal(w.Body.String())
	}
}

func TestWebChildPaths(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.URL.RequestURI())
	}))
	defer backend.Close()
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	waf := section{".name": "guard", ".type": "waf", "enabled": "1", "path": "^/api/private"}
	parent := section{".name": "parent", ".type": "site", "enabled": "1", "host": "test.example", "port": "8080", "policy": "guard", "action": "redirect", "upstream": "https://root.example/"}
	child := section{".name": "child", ".type": "site", "enabled": "1", "mapping": "parent", "path": "/api", "action": "proxy", "upstream": backend.URL}
	nested := section{".name": "specific", ".type": "site", "enabled": "1", "mapping": "parent", "path": "/api/docs", "action": "redirect", "upstream": "https://docs.example/"}
	rows := []section{main, waf, parent, child, nested}
	cfg, err := parseSettings(rows)
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.retireWebTables()
	for _, family := range []string{ipv4, ipv6} {
		l := new(listener)
		l.table.Store(g.sites[webEndpoint{family, 8080}])
		for _, tc := range []struct {
			path  string
			code  int
			value string
		}{
			{"/api", 200, "/api"}, {"/api/items?id=3", 200, "/api/items?id=3"}, {"/apis", 307, parent["upstream"]},
			{"/api/docs/topic", 307, nested["upstream"]}, {"/api/private", 403, ""},
		} {
			r := httptest.NewRequest("GET", tc.path, nil)
			r.Host = parent["host"]
			w := httptest.NewRecorder()
			l.ServeHTTP(w, r)
			value := w.Header().Get("Location")
			if tc.code == 200 {
				value = w.Body.String()
			}
			if w.Code != tc.code || value != tc.value {
				t.Errorf("%s %s: %d %s", family, tc.path, w.Code, value)
			}
		}
	}
	for _, invalid := range []string{"", "/", "api", "/api", "/api/", "/a//b", "/a/../b", "/abc?q=1", "/a%2fb"} {
		nested["path"] = invalid
		if _, err := parseSettings(rows); err == nil {
			t.Errorf("invalid or duplicate prefix %q accepted", invalid)
		}
	}
	nested["path"] = "/api/docs"
	nested["mapping"] = child.id()
	if _, err := parseSettings(rows); err == nil {
		t.Fatal("chained sites accepted")
	}
}

func TestWebTableRetiresResourcesAfterRequestsFinish(t *testing.T) {
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	table := &webTable{resources: []io.Closer{dir}}
	if !table.acquire() {
		t.Fatal("new Web table rejected its first request")
	}
	table.retire()

	file, err := dir.Open(".")
	if err != nil {
		t.Fatalf("active request lost its directory root: %v", err)
	}
	file.Close()
	table.release()

	if _, err := dir.Open("."); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("retired directory root stayed open: %v", err)
	}
}

func TestPolicyAndProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name, want := range map[string]string{"X-Forwarded-For": "192.0.2.10", "X-Real-IP": "192.0.2.10", "X-Forwarded-Host": "files.example", "X-Forwarded-Proto": "http"} {
			if got := r.Header.Get(name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
		if r.Host != "files.example" {
			t.Errorf("host = %q", r.Host)
		}
		// HTTP/1 handlers must finish reading before beginning the response.
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		w.Write(data)
	}))
	defer backend.Close()
	proxy, _, err := (&gateway{}).siteHandler(section{"action": "proxy", "upstream": backend.URL, "preserve": "1"})
	if err != nil {
		t.Fatal(err)
	}
	const small = `{"message":"hello"}`
	large := strings.Repeat("a", 2200)
	for _, tc := range []struct {
		name, mode, path, body string
		status                 int
		observed, blocked      uint64
	}{
		{"normal", "block", "/files", small, 200, 0, 0},
		{"observe", "observe", "/private", small, 200, 1, 0},
		{"block", "block", "/private", small, 403, 0, 1},
		{"chunked_observe", "observe", "/files", large, 200, 1, 0},
		{"chunked_block", "block", "/files", large, 413, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := compilePolicy(section{".name": "policy", "mode": tc.mode, "path": "^/private$", "body": "1"})
			if err != nil {
				t.Fatal(err)
			}
			g := &gateway{webCounters: &webCounters{}, notes: map[string]string{}}
			r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
			r.RemoteAddr = "192.0.2.10:12345"
			r.Host = "files.example"
			r.Header.Set("X-Forwarded-For", "192.0.2.99")
			r.Header.Set("Content-Type", "application/json")
			if tc.body == large {
				r.ContentLength = -1
				r.Header.Set("Content-Type", "text/plain")
			}
			w := httptest.NewRecorder()
			p.wrap(g, proxy).ServeHTTP(w, r)
			if w.Code != tc.status || g.observed.Load() != tc.observed || g.blocked.Load() != tc.blocked {
				t.Fatalf("status %d, observed %d, blocked %d, notes %v", w.Code, g.observed.Load(), g.blocked.Load(), g.notes)
			}
			if tc.status == 200 && w.Body.String() != tc.body {
				t.Errorf("backend echo changed, length %d, want %d", w.Body.Len(), len(tc.body))
			}
		})
	}
}

func TestPolicyRateLimitAndBanExpiry(t *testing.T) {
	p, err := compilePolicy(section{"rate": "1", "hits": "1", "ban": "5"})
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.10")
	for _, tc := range []struct {
		at     int64
		denied bool
	}{{100, false}, {100, true}, {101, true}, {105, false}} {
		reason := p.check(ip, tc.at, false)
		if (reason != "") != tc.denied {
			t.Fatalf("time %d, denial %q, want denied %v", tc.at, reason, tc.denied)
		}
	}
}
