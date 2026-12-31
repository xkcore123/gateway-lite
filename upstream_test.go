package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWebParentOptionsAndProxy(t *testing.T) {
	var calls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "service.example" || r.Header.Get("Authorization") != "" {
			t.Error("proxy host or forwarded auth")
		}
		calls.Add(1)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	site := section{".name": "site", ".type": "site", "enabled": "1", "action": "proxy", "family": "ipv4", "port": "8443", "host": "entry.example", "upstream": "http://service.example", "proxy": proxy.URL, "health_path": "/health", "site_concurrency": "1", "cors_origins": "https://app.example"}
	cfg, err := parseSettings([]section{{".type": "global", ".name": "main", "enabled": "1"}, site})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.retireWebTables()
	g.health["site"].check(t.Context())
	login, err := basicLogins("one:test\r\ntwo:two:test")
	if err != nil || len(login) != 2 {
		t.Fatal(err)
	}
	if _, err := basicLogins("one:test\none:second"); err == nil {
		t.Fatal("duplicate login")
	}
	parent := g.sites[webEndpoint{ipv4, 8443}].hosts["entry.example"].handler
	req := httptest.NewRequest("OPTIONS", "http://entry.example/", nil)
	req.Header.Set("Origin", "https://app.example")
	req.Header.Set("Access-Control-Request-Method", "GET")
	preflight := httptest.NewRecorder()
	parent.ServeHTTP(preflight, req)
	if preflight.Code != 204 {
		t.Fatal(preflight.Code)
	}
	h, resource, err := g.siteHandler(site)
	if err != nil {
		t.Fatal(err)
	}
	defer resource.Close()
	var active atomic.Int64
	h = limitSite(siteCORS(requireBasic(h, login...), []string{"https://app.example"}), &active, 1)
	for _, tc := range []struct {
		method, origin string
		auth           bool
		code           int
	}{
		{"OPTIONS", "https://app.example", false, 204}, {"OPTIONS", "https://wrong.example", false, 403},
		{"GET", "https://app.example", false, 401}, {"GET", "https://app.example", true, 200}, {"GET", "https://wrong.example", true, 200},
	} {
		r := httptest.NewRequest(tc.method, "http://entry.example/", nil)
		r.Header.Set("Origin", tc.origin)
		if tc.method == "OPTIONS" {
			r.Header.Set("Access-Control-Request-Method", "GET")
		}
		if tc.auth {
			r.SetBasicAuth("two", "two:test")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatal(tc, w.Code)
		}
		if tc.method == "GET" && tc.auth {
			values := w.Header().Values("Access-Control-Allow-Origin")
			if tc.origin == site["cors_origins"] && (len(values) != 1 || values[0] != tc.origin) || tc.origin != site["cors_origins"] && len(values) != 0 {
				t.Fatal(values)
			}
		}
	}
	active.Store(1)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://entry.example/", nil))
	if w.Code != 429 || calls.Load() != 3 {
		t.Fatal(w.Code, calls.Load())
	}
}

func TestProxyChecksRewriteAndHeaders(t *testing.T) {
	var probes, calls atomic.Int32
	var down atomic.Bool
	backend := func(id string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Route") != "site" || r.Host != "lab.example" {
				t.Error("wrong header or Host", r.Header, r.Host)
			}
			if r.URL.Path == "/ready" {
				probes.Add(1)
				if id == "b" && down.Load() {
					http.Redirect(w, r, "/login", 302)
					return
				}
				w.WriteHeader(204)
				return
			}
			calls.Add(1)
			fmt.Fprint(w, id, " ", r.Method, " ", r.URL.RequestURI())
		}))
	}
	a, b := backend("a"), backend("b")
	defer a.Close()
	defer b.Close()
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	parent := section{".type": "site", ".name": "home", "enabled": "1", "host": "lab.example", "port": "8080", "action": "redirect", "upstream": "https://example.net"}
	rule := section{".type": "site", ".name": "api", "enabled": "1", "action": "proxy", "preserve": "1", "mapping": "home", "path": "/api", "upstream": a.URL + "/base | " + b.URL + "/base", "headers": "X-Route: site", "health_path": "/ready", "rewrite": "/v2"}
	cfg, err := parseSettings([]section{main, parent, rule})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.retireWebTables()
	if probes.Load() != 0 || len(g.health) != 1 {
		t.Fatal("configuration check triggered probes or allocated duplicate workers")
	}
	h := g.health["api"]
	request := func(family string, code int, want string) {
		t.Helper()
		r := httptest.NewRequest("POST", "/%61pi/x%2Fy?a=%23", nil)
		r.Host = parent["host"]
		r.Header.Set("X-Route", "client")
		w := httptest.NewRecorder()
		g.sites[webEndpoint{family, 8080}].hosts[r.Host].handler.ServeHTTP(w, r)
		if w.Code != code || w.Body.String() != want || r.URL.RequestURI() != "/%61pi/x%2Fy?a=%23" || r.Header.Get("X-Route") != "client" {
			t.Fatalf("%d %q original=%s", w.Code, w.Body.String(), r.URL.RequestURI())
		}
	}
	request(ipv4, 503, "")
	down.Store(true)
	h.check(t.Context())
	const suffix = " POST /base/v2/x%2Fy?a=%23"
	request(ipv4, 200, "a"+suffix)
	request(ipv6, 200, "a"+suffix)
	down.Store(false)
	h.check(t.Context())
	request(ipv4, 200, "a"+suffix)
	request(ipv4, 200, "b"+suffix)
	if calls.Load() != 4 || probes.Load() != 4 {
		t.Fatal(calls.Load(), probes.Load())
	}
	next, err := prepareReload(cfg, g)
	if err != nil {
		t.Fatal(err)
	}
	defer next.retireWebTables()
	if ready := next.health["api"].ready.Load(); ready == nil || len(*ready) != 2 {
		t.Fatal("reload lost health state")
	}
	a.Close()
	b.Close()
	h.check(t.Context())
	request(ipv6, 503, "")
}

func TestProxyOptions(t *testing.T) {
	for _, tc := range []struct{ raw, prefix, replacement, want string }{
		{"/api", "/api", "/", "/"}, {"/api/", "/api", "/v2", "/v2/"}, {"/api?q=1", "/api", "/v2", "/v2?q=1"},
		{"/api%2Fa%2Fb", "/api", "/", "/a%2Fb"}, {"/p%2Fq", "", "/app", "/app/p%2Fq"},
	} {
		r := httptest.NewRequest("GET", tc.raw, nil)
		rewritePath(r.URL, tc.prefix, tc.replacement)
		if r.URL.RequestURI() != tc.want {
			t.Errorf("%s got %s", tc.raw, r.URL.RequestURI())
		}
	}
	for _, s := range []section{{"rewrite": "/a/.."}, {"rewrite": "https://example.com"}, {"health_path": "//other"}, {"health_path": "/ok?q=1"}, {"headers": "Host: override"}, {"headers": "x-real-ip: fake"}, {"headers": "TE: trailers"}, {"headers": "X: a\r\nY: b"}, {"headers": strings.Repeat("x", 8193)}} {
		s["action"], s["upstream"] = "proxy", "http://127.0.0.1"
		if validateWebAction(s) == nil {
			t.Error("invalid proxy option accepted")
		}
	}
}
