package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func createGateway(t *testing.T, sections ...section) *gateway {
	t.Helper()
	cfg, err := parseSettings(sections)
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.retireWebTables)
	return g
}
func TestCloudflareOwnership(t *testing.T) {
	rule := section{".name": "multi", "host": "lab.example"}
	addr := interfaceStatus{V4: []interfaceAddress{{Address: "1.1.1.1"}, {Address: "1.1.1.1"}, {Address: "10.0.0.1"}, {Address: "8.8.8.8"}}}
	_, values, err := publicSet(addr, false, addressFilter{})
	if err != nil || values != "1.1.1.1 8.8.8.8" {
		t.Fatal(values, err)
	}
	if _, _, err = publicSet(interfaceStatus{}, false, addressFilter{}); err == nil {
		t.Fatal("empty source")
	}
	for _, fail := range []bool{true, false} {
		var actions []string
		client := &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
			actions = append(actions, req.Method)
			w := httptest.NewRecorder()
			var rows []record
			switch req.Method {
			case "GET":
				for i, ip := range []string{"1.1.1.1", "9.9.9.9", "8.8.4.4"} {
					item := record{ID: strings.Repeat(string(rune('a'+i)), 32), Content: ip, Name: rule["host"], Type: "A"}
					if i == 1 {
						item.Comment = "qingdu:multi"
					}
					rows = append(rows, item)
				}
			case "POST":
				var row record
				if json.NewDecoder(req.Body).Decode(&row) != nil || row.Comment != "qingdu:multi" || row.Content != "8.8.8.8" {
					t.Fatal(row)
				}
				if fail {
					w.WriteHeader(503)
				}
			case "DELETE":
				if !strings.HasSuffix(req.URL.Path, strings.Repeat("b", 32)) {
					t.Fatal("unmanaged change")
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": rows})
			return w.Result(), nil
		})}
		err := (cf{client: client}).reconcile(t.Context(), rule, "A", strings.Fields(values))
		expected := []string{"GET", "POST"}
		if !fail {
			expected = append(expected, "DELETE")
		}
		if (err != nil) != fail || !slices.Equal(actions, expected) {
			t.Fatal(actions, err)
		}
	}
}
func TestNativeRecordRequests(t *testing.T) {
	for _, provider := range []string{"alidns", "dnspod"} {
		var calls int
		api := nativeDNS{provider: provider, id: "fixture", key: "sample", domain: "lab.example", ttl: 600}
		api.client = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			w := httptest.NewRecorder()
			if provider == "alidns" {
				if req.FormValue("Signature") == "" || req.FormValue("Action") == "" {
					t.Fatal("missing RPC signature")
				}
				json.NewEncoder(w).Encode(map[string]any{"RecordId": "123"})
			} else {
				if req.Header.Get("Authorization") == "" || req.Header.Get("X-TC-Action") == "" {
					t.Fatal("missing TC3 signature")
				}
				json.NewEncoder(w).Encode(map[string]any{"Response": map[string]int{"RecordId": 123}})
			}
			return w.Result(), nil
		})}
		id, err := api.write(t.Context(), "svc.lab.example", "A", "1.1.1.1", false)
		if err != nil || calls != 2 || id != "123" {
			t.Fatal(calls, id, err)
		}
		if _, err = api.write(t.Context(), "other.example", "TXT", "x", true); err == nil || calls != 2 {
			t.Fatal("zone mismatch")
		}
	}
	if compatibleTXT("arbitrary", "tcp://1.1.1.1:444") {
		t.Fatal("foreign TXT")
	}
}
func TestKeepaliveAndOutboundSelection(t *testing.T) {
	m := section{".name": "main", ".type": "global", "enabled": "1", "tcp_keepalive_ipv4": "keep.example:443", "tcp_servers_ipv4": "binding.example:3478"}
	s := section{".name": "bt", ".type": "stun", "enabled": "1", "target": "none", "proto": "tcp", "port": "46000"}
	g := createGateway(t, m, s)
	rule := g.config.byName["bt"]
	if rule["server"] != m["tcp_servers_ipv4"] || rule["keepalive"] != m["tcp_keepalive_ipv4"] || s["keepalive"] != "" {
		t.Fatal(rule)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		keepTCP(ctx, section{"proto": "tcp", "port": "0"}, uplink{addr: netip.MustParseAddr("127.0.0.1")}, []string{listener.Addr().String()})
	}()
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("keepalive leaked")
	}
}
func TestTimeWindowDependency(t *testing.T) {
	m := section{".name": "main", ".type": "global", "enabled": "1"}
	site := section{".name": "home", ".type": "site", "enabled": "1", "host": "a.example", "port": "1111", "active_hours": "22:00-05:00", "action": "text"}
	child := section{".name": "api", ".type": "site", "enabled": "1", "mapping": "home", "path": "~^/api", "action": "text"}
	rule := section{".name": "front", ".type": "forward", "enabled": "1", "proto": "tcp", "target": "web", "port": "1111", "dest": "1111"}
	cfg, err := parseSettings([]section{m, site, child, rule})
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 12, 29, 12, 0, 0, 0, time.Local)
	cfg.applyWindows(day)
	if len(cfg.all) != 0 || cfg.windowChanged(day) || !cfg.windowChanged(day.Add(11*time.Hour)) {
		t.Fatal(cfg.paused)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var status struct{ Paused map[string]bool }
	if json.Unmarshal(g.status(""), &status) != nil || !status.Paused["front"] || !status.Paused["home"] || !status.Paused["api"] {
		t.Fatal("missing paused state", status.Paused)
	}
}

func TestCredentialInputKinds(t *testing.T) {
	got, err := credentialValue("alice:first:part\r\nbob:second\r\n", "basic_secret")
	if err != nil || got != "alice:first:part\nbob:second" {
		t.Fatal("multiline Basic credentials", err)
	}
	for _, item := range []struct{ value, kind string }{
		{"a:first\na:repeat", "basic_secret"}, {"two\nlines", ""}, {"invalid\nbase64", "ech_secret"},
		{"one", "unknown"}, {strings.Repeat("x", 4097), ""}, {"zero\x00byte", ""},
	} {
		if _, err := credentialValue(item.value, item.kind); err == nil {
			t.Fatal("invalid input accepted", item.kind)
		}
	}
	if _, err := credentialValue("token/with+symbols=", ""); err != nil {
		t.Fatal(err)
	}
}

func TestOnceSurvivesReloadDuringDelay(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	for _, schedule := range []string{"@boot", "@once " + time.Now().Add(time.Hour).UTC().Format(time.RFC3339)} {
		job := section{".name": "once", ".type": "job", "enabled": "1", "action": "ddns", "schedule": schedule, "delay": "20"}
		key := job.id() + "/" + schedule
		old, next := createGateway(t, main, job), createGateway(t, main, job)
		ctx, cancel := context.WithCancel(t.Context())
		old.cancel = cancel
		old.scheduleOnce(ctx, job)
		old.stop(next)
		if next.once[key].IsZero() || len(old.forceDNS) != 0 {
			t.Fatal("reload consumed pending trigger", schedule)
		}
		// Simulate passing the deadline while reloading, without a wall-clock wait.
		next.once[key] = time.Now().Add(-time.Minute)
		next.scheduleOnce(t.Context(), job)
		next.wait.Wait()
		if len(next.forceDNS) != 1 || !next.once[key].IsZero() {
			t.Fatal("pending trigger lost", schedule)
		}
		<-next.forceDNS
		next.scheduleOnce(t.Context(), job)
		next.wait.Wait()
		if len(next.forceDNS) != 0 {
			t.Fatal("trigger ran twice", schedule)
		}
	}
}
func TestPublicCacheAndRegex(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=60")
		io.WriteString(w, "ok")
	}))
	defer server.Close()
	m := section{".name": "main", ".type": "global", "enabled": "1"}
	site := section{".name": "home", ".type": "site", "enabled": "1", "host": "a.example", "port": "1111", "action": "proxy", "upstream": server.URL, "default_site": "1", "cache_kib": "64", "forbidden": "/data"}
	child := section{".name": "api", ".type": "site", "enabled": "1", "mapping": "home", "path": "~^/api/[0-9]+$", "action": "text", "text": "child"}
	g := createGateway(t, m, site, child)
	l := &listener{}
	l.table.Store(g.sites[webEndpoint{ipv4, 1111}])
	for _, tc := range []struct {
		path, cookie, want string
		code               int
	}{{"/", "", "ok", 200}, {"/", "", "ok", 200}, {"/", "a=b", "ok", 200}, {"/api/9", "", "child", 200}, {"/data/x", "", "", 403}} {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.Host = "unknown.example"
		if tc.cookie != "" {
			r.Header.Set("Cookie", tc.cookie)
		}
		w := httptest.NewRecorder()
		l.ServeHTTP(w, r)
		if w.Code != tc.code || w.Body.String() != tc.want {
			t.Fatal(tc.path, w.Code, w.Body.String())
		}
	}
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
}
func TestJobGroupAndSharedHook(t *testing.T) {
	var calls atomic.Int32
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(503) }))
	defer web.Close()
	m := section{".name": "main", ".type": "global", "enabled": "1", "hook_endpoint": web.URL, "hook_method": "PUT", "hook_outbound": "tcp4"}
	child := section{".name": "send", ".type": "job", "enabled": "1", "action": "webhook", "hook_template": "shared", "schedule": "@manual"}
	sync := section{".name": "sync", ".type": "job", "enabled": "1", "action": "ddns", "schedule": "@manual"}
	group := section{".name": "all", ".type": "job", "enabled": "1", "action": "group", "schedule": "@boot", "tasks": "send sync", "stop_error": "1"}
	g := createGateway(t, m, child, sync, group)
	if err := g.job(t.Context(), group); err == nil || len(g.forceDNS) != 0 || calls.Load() != 1 {
		t.Fatal(err)
	}
	group["parallel"] = "1"
	group["stop_error"] = "0"
	if err := g.job(t.Context(), group); err == nil || len(g.forceDNS) != 1 || calls.Load() != 2 {
		t.Fatal(err)
	}
	group["tasks"] = "all"
	if _, err := parseSettings([]section{m, child, sync, group}); err == nil {
		t.Fatal("recursive group")
	}
}
func TestCrossPoolAndScopedMeters(t *testing.T) {
	m := section{".name": "main", ".type": "global", "enabled": "1"}
	s := section{".name": "multi", ".type": "forward", "enabled": "1", "proto": "tcp", "port": "18000", "dest": "443", "target": "fd00::1 fd00::2", "nat46": "1"}
	group := createGateway(t, m, s).routes[ipv4]
	link := uplink{"eth1", netip.MustParseAddr("100.64.1.3")}
	entries := group.entries(link, nil)
	if strings.Count(entries, "add element inet fw4 qd_tcp ") != 1 || !strings.Contains(entries, "qd_x_tcp_2 {") || !strings.Contains(entries, "fd00::2 . 443") {
		t.Fatal(entries)
	}
	s["target"] = "192.168.50.100"
	s["nat46"] = "0"
	s["ip_rate_kib"] = "6"
	s["port_rate_in_kib"] = "5"
	s["flow_rate_out_kib"] = "7"
	group = createGateway(t, m, s).routes[ipv4]
	entries = group.entries(link, nil)
	if !strings.Contains(entries, "qd_no_offload { tcp") || strings.Count(entries, "add element inet fw4 qd_cap_") != 3 {
		t.Fatal(entries)
	}
}
func TestProofAndLogin(t *testing.T) {
	r := httptest.NewRequest("GET", "/.well-known/acme-challenge/test", nil)
	r.Host = "home.example"
	key := r.Host + r.URL.Path
	httpProofs.Store(key, "proof")
	defer httpProofs.Delete(key)
	w := httptest.NewRecorder()
	if !serveProof(w, r) || w.Body.String() != "proof" {
		t.Fatal(w.Body.String())
	}
	r.Host = "elsewhere.example"
	if serveProof(w, r) {
		t.Fatal("wrong host")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/base/api/v2/auth/login" || r.FormValue("username") != "lab" {
			w.WriteHeader(403)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "SID", Value: "sample", Path: "/"})
		io.WriteString(w, "Ok.")
	}))
	defer server.Close()
	endpoint, _ := url.Parse(server.URL + "/base/api/v2/app/setPreferences")
	if _, err := qbLogin(t.Context(), endpoint, "lab:fixture"); err != nil {
		t.Fatal(err)
	}
}
func TestMacHotplugSource(t *testing.T) {
	script := ". ./files/etc/hotplug.d/iface/95-qingdu\nINTERFACE=lan\nconfig_get() { case $3 in enabled) enabled=1;; lookup) lookup=lan;; TYPE) kind=ddns;; source) source=mac6;; target) target=host;; esac; }\nqingdu_address_interface unit\ntest \"$qingdu_refresh\" = 1"
	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
}
