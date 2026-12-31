package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWebhookTemplatesAndConcurrentManual(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1", "hook_payload": "{rule} {status}"}
	rule := section{".type": "ddns", ".name": "example", "enabled": "1", "provider": "noip", "source": "wan", "host": "test.example", "secret": "lab", "user": "lab"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&body) != nil || body["msg_type"] != "text" {
			t.Error("bad notification")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	job := section{".name": "msg", ".type": "job", "enabled": "1", "action": "webhook", "mapping": "example", "schedule": "@ddns", "hook_template": "global", "endpoint": server.URL}
	cfg, err := parseSettings([]section{main, rule, job})
	if err != nil || cfg.byName["msg"]["payload"] != main["hook_payload"] || job["payload"] != "" {
		t.Fatal(err)
	}
	job["payload"] = "notify {host} {error}"
	for _, kind := range []string{"wecom", "dingtalk", "feishu"} {
		job["hook_template"] = kind
		cfg, err = parseSettings([]section{main, rule, job})
		if err != nil || !json.Valid([]byte(cfg.byName["msg"]["payload"])) {
			t.Fatal(kind, err)
		}
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := g.ruleHooks[rule.id()][0]
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h.publish(ruleEvent{value: "1.1.1.1"})
	var worker sync.WaitGroup
	worker.Go(func() { g.runRuleHook(ctx, h) })
	for i := range 10 {
		h.publish(ruleEvent{failure: strings.Repeat("x", i+1)})
		if err := g.testWebhook(ctx, h.job); err != nil {
			t.Error(err)
		}
		g.recordHook(h.job, "手动", nil)
		g.status("")
	}
	cancel()
	worker.Wait()
	if len(g.history["msg"]) != 6 || h.latest.failure != "xxxxxxxxxx" {
		t.Fatal(g.history, h.latest)
	}
}

func TestWebhookRetryAndRebind(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	stun := section{".name": "edge", ".type": "stun", "enabled": "1", "family": ipv6, "proto": "udp", "port": "15100", "dest": "9000", "server": "stun.example:3478", "target": "fd12::8"}
	job := section{".name": "notify", ".type": "job", "enabled": "1", "action": "webhook", "schedule": "@stun", "method": "PATCH", "mapping": "edge",
		"endpoint": "https://example.com/push/{rule}?to={addr}", "headers": "Content-Type: application/json\nX-Transport: {proto}", "payload": `{"ip":"{ip}","port":{port}}`}
	cfg, err := parseSettings([]section{main, stun, job})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wan := uplink{"wan", netip.MustParseAddr("2001:db8::1")}
	addr := netip.AddrPortFrom(wan.addr, 40001)
	active := map[string]observation{"edge": {mapped: addr}}
	var calls int
	original := apiClient
	t.Cleanup(func() { apiClient = original })
	apiClient = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		var body struct {
			IP   string
			Port uint16
		}
		if req.Method != "PATCH" || req.URL.Path != "/push/edge" || req.URL.Query().Get("to") != addr.String() || req.Header.Get("X-Transport") != "udp" ||
			json.NewDecoder(req.Body).Decode(&body) != nil || body.IP != wan.addr.String() || body.Port != addr.Port() {
			t.Fatal("incorrect rendered webhook")
		}
		w := httptest.NewRecorder()
		if calls == 1 {
			w.WriteHeader(503)
		}
		return w.Result(), nil
	})}
	var state updateState
	run := func(want int) {
		t.Helper()
		g.routes[ipv6].report(wan, active, nil, g.changed)
		state = g.runUpdate(t.Context(), job, state, &updateBatch{})
		if calls != want {
			t.Fatalf("got %d calls, want %d", calls, want)
		}
	}
	run(1)
	if g.published[job.id()].mapped.IsValid() || !strings.Contains(g.notes[job.id()], "503") {
		t.Fatal("failed delivery recorded as success")
	}
	run(1)
	state.due = time.Time{}
	run(2)
	state.due = time.Time{}
	run(2)
	addr = netip.AddrPortFrom(wan.addr, 40002)
	active["edge"] = observation{mapped: addr}
	run(3)
	delete(active, "edge")
	run(3)
	active["edge"] = observation{mapped: addr}
	run(4)
}

func TestWebhookLimitsAndManualIsolation(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	rule := section{".name": "edge", ".type": "stun", "enabled": "1", "proto": "udp", "port": "15100", "dest": "9000", "server": "stun.example:3478", "target": "192.168.50.9"}
	job := section{".name": "send", ".type": "job", "enabled": "1", "action": "webhook", "schedule": "@stun", "mapping": "edge", "endpoint": "https://example.org/{port}", "success": "yes", "retries": "1", "retry_interval": "2"}
	cfg, err := parseSettings([]section{main, rule, job})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	g.routes[ipv4].mappings = map[string]netip.AddrPort{"edge": netip.MustParseAddrPort("1.1.1.1:4000")}
	old := apiClient
	t.Cleanup(func() { apiClient = old })
	calls := 0
	apiClient = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		w := httptest.NewRecorder()
		if calls == 2 || req.URL.Path == "/4001" {
			w.WriteString("yes")
		}
		return w.Result(), nil
	})}
	state := g.runUpdate(t.Context(), job, updateState{}, &updateBatch{})
	if time.Until(state.due) > 2*time.Second || time.Until(state.due) < time.Second {
		t.Fatal(state)
	}
	if err := g.testWebhook(t.Context(), job); err != nil || g.published["send"].mapped.IsValid() {
		t.Fatal("manual test consumed event", err)
	}
	for range 3 {
		state.due = time.Time{}
		state = g.runUpdate(t.Context(), job, state, &updateBatch{})
	}
	if calls != 3 || !strings.Contains(g.notes["send"], "上限") {
		t.Fatal(calls, g.notes)
	}
	g.routes[ipv4].mappings["edge"] = netip.MustParseAddrPort("1.1.1.1:4001")
	g.runUpdate(t.Context(), job, state, &updateBatch{})
	if calls != 4 || g.published["send"].mapped.Port() != 4001 {
		t.Fatal(calls)
	}
}

func TestDelayedNotificationTracksNewestMapping(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	rule := section{".name": "edge", ".type": "stun", "enabled": "1", "proto": "udp", "port": "15100", "dest": "9000", "server": "stun.example:3478", "target": "192.168.50.9"}
	job := section{".name": "notify", ".type": "job", "enabled": "1", "action": "webhook", "schedule": "@stun", "mapping": "edge", "endpoint": "https://example.org/{port}", "delay": "10"}
	g := createGateway(t, main, rule, job)
	old := apiClient
	t.Cleanup(func() { apiClient = old })
	var sent []string
	apiClient = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
		sent = append(sent, req.URL.Path)
		return httptest.NewRecorder().Result(), nil
	})}
	var state updateState
	run := func(addr netip.AddrPort) {
		g.routes[ipv4].mappings = map[string]netip.AddrPort{"edge": addr}
		state = g.runUpdate(t.Context(), job, state, &updateBatch{})
	}
	run(netip.MustParseAddrPort("203.0.113.7:41001"))
	run(netip.AddrPort{})
	if len(g.delayed) != 0 {
		t.Fatal("expired mapping still scheduled")
	}
	run(netip.MustParseAddrPort("203.0.113.7:41002"))
	addr := netip.MustParseAddrPort("203.0.113.7:41003")
	run(addr)
	if len(sent) != 0 || state.attempted != addr || g.delayed[job.id()].mapped != addr || !state.due.After(time.Now()) {
		t.Fatal("delivery delay ignored", state, sent)
	}
	state.due = time.Now().Add(-time.Second)
	g.delayed[job.id()] = observation{mapped: addr, at: state.due}
	run(addr)
	run(addr)
	if len(sent) != 1 || sent[0] != "/41003" || len(g.delayed) != 0 {
		t.Fatal("wrong delayed delivery", sent)
	}
}

func TestDNSHookLifecycle(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	rule := section{".name": "dns", ".type": "ddns", "enabled": "1", "provider": "cloudflare", "zone": strings.Repeat("a", 32), "secret": "test", "host": "lab.example", "source": "interface4", "lookup": "wan"}
	job := section{".name": "event", ".type": "job", "enabled": "1", "action": "webhook", "mapping": "dns", "schedule": "@ddns", "endpoint": "https://example.com/{rule}?status={status}", "headers": "Content-Type: application/json", "payload": `{"host":"{host}","type":"{type}","value":"{value}","error":"{error}"}`}
	cfg, err := parseSettings([]section{main, rule, job})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := g.ruleHooks["dns"][0]
	addr := netip.MustParseAddrPort("1.1.1.1:0")
	batch := updateBatch{interfaces: map[string]interfaceStatus{"wan": {V4: []interfaceAddress{{Address: "1.1.1.1"}}}}}
	for _, success := range []bool{true, true, false, false, true} {
		if success {
			g.published["dns"] = observation{mapped: addr, at: time.Now()}
		} else {
			delete(g.published, "dns")
			rule["secret"] = "!"
		}
		same := (h.latest != ruleEvent{}) && (h.latest.failure == "") == success
		err := g.updateDNS(t.Context(), rule, netip.AddrPort{}, &batch)
		if (err == nil) != success || (len(h.events) == 0) != same {
			t.Fatalf("unexpected event for %t, %v", success, err)
		}
		if !same {
			event := <-h.events
			if (event.value == "1.1.1.1") != success || (event.failure != "") == success {
				t.Fatal(event)
			}
		}
	}
	h.publish(ruleEvent{failure: "old"})
	h.publish(ruleEvent{failure: "HTTP 503"})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	original := apiClient
	t.Cleanup(func() { apiClient = original })
	apiClient = &http.Client{Transport: dnsTransport(func(req *http.Request) (*http.Response, error) {
		defer cancel()
		var body map[string]string
		if req.URL.Path != "/dns" || req.URL.Query().Get("status") != "error" || json.NewDecoder(req.Body).Decode(&body) != nil || body["host"] != "lab.example" || body["type"] != "A" || body["error"] != "HTTP 503" || body["value"] != "" {
			t.Fatal(body)
		}
		return httptest.NewRecorder().Result(), nil
	})}
	g.runRuleHook(ctx, h)
	if h.delivered.failure != "HTTP 503" {
		t.Fatal(h.delivered)
	}
	for _, bad := range []section{{"schedule": "@ddns", "mapping": "dns", "payload": "{port}"}, {"schedule": "@ddns"}, {"schedule": "@stun", "mapping": "dns"}, {"schedule": "@hourly", "payload": "{value}"}} {
		bad["endpoint"] = "https://example.com"
		if cfg.validateWebhook(bad) == nil {
			t.Fatal(bad)
		}
	}
}

func TestWebhookPayloadEscaping(t *testing.T) {
	values := map[string]string{"{secret}": `a"b\c&d +{port}`}
	body, err := webhookPayload(`{"key":"{secret}"}`, "application/json; charset=utf-8", values)
	var decoded map[string]string
	if err != nil || json.Unmarshal([]byte(body), &decoded) != nil || decoded["key"] != values["{secret}"] {
		t.Fatal("invalid JSON interpolation")
	}
	body, err = webhookPayload("key={secret}", "application/x-www-form-urlencoded", values)
	fields, parseErr := url.ParseQuery(body)
	if err != nil || parseErr != nil || len(fields) != 1 || fields.Get("key") != values["{secret}"] {
		t.Fatal("invalid form interpolation")
	}
	for _, invalid := range []section{
		{"endpoint": "https://example.com", "schedule": "@stun"},
		{"endpoint": "https://example.com/{secret}"},
		{"endpoint": "https://example.com", "headers": "Host: other.example"},
		{"endpoint": "https://example.com", "headers": "Content-Type: application/json", "payload": "{"},
		{"endpoint": "http://example.com/"},
	} {
		if err := (&settings{}).validateWebhook(invalid); err == nil {
			t.Error("accepted invalid webhook")
		}
	}
}
