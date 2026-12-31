package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRenewWindowAndManualQueue(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	rule := section{".type": "cert", ".name": "lab", "enabled": "1", "mode": "acme", "host": "lab.example", "zone": strings.Repeat("a", 32), "email": "admin@example.org", "secret": "dummy", "agree": "1"}
	for _, days := range []string{"0", "61", "3.5", "-1", "bad", "1", "30", "60", ""} {
		rule["renew_days"] = days
		_, err := parseSettings([]section{main, rule})
		if (err == nil) != (days == "" || days == "1" || days == "30" || days == "60") {
			t.Fatal(days, err)
		}
	}
	cfg, err := parseSettings([]section{main, rule})
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := g.certs["lab"]
	pair := &tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{"lab.example"}, NotAfter: time.Now().Add(40 * 24 * time.Hour)}}
	c.pair.Store(pair)
	// Stop at credential lookup if an order would have been created.
	rule["secret"] = "!"
	if err := c.renew(t.Context(), rule, false); err != nil {
		t.Fatal(err)
	}
	rule["renew_days"] = "45"
	if err := c.renew(t.Context(), rule, false); err == nil {
		t.Fatal("custom window skipped")
	}
	rule["renew_days"] = "1"
	g.manualCert = make(chan manualRequest, 1)
	req := manualRequest{"renew", "lab"}
	if g.enqueueManual(manualRequest{"sync", "lab"}) == "" || g.enqueueManual(manualRequest{"renew", "missing"}) == "" {
		t.Fatal("wrong rule accepted")
	}
	c.checking = true
	if g.enqueueManual(req) == "" {
		t.Fatal("concurrent order accepted")
	}
	c.checking = false
	if g.enqueueManual(req) != "" || g.enqueueManual(req) == "" {
		t.Fatal("duplicate manual order")
	}
	if !g.checkCert(t.Context(), "lab", false).IsZero() {
		t.Fatal("scheduled renewal jumped queue")
	}
	g.checkCert(t.Context(), (<-g.manualCert).Name, true)
	if !strings.Contains(g.manualResults["lab"], "凭据名无效") || c.pair.Load() != pair || c.checking {
		t.Fatal(g.manualResults)
	}
}

func TestCertificateChangeHook(t *testing.T) {
	main := section{".type": "global", ".name": "main", "enabled": "1"}
	rule := section{".type": "cert", ".name": "lab", "enabled": "1", "mode": "acme", "host": "lab.example", "zone": strings.Repeat("a", 32), "email": "admin@example.org", "secret": "dummy", "agree": "1"}
	job := section{".type": "job", ".name": "onchange", "enabled": "1", "action": "webhook", "mapping": "lab", "schedule": "@cert", "endpoint": "https://example.org/{rule}?fp={fingerprint}&until={expires}"}
	cfg, err := parseSettings([]section{main, rule, job})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"{ip}", "{error}", "{status}", "{value}"} {
		job["payload"] = key
		if cfg.validateWebhook(job) == nil {
			t.Fatal(key)
		}
	}
	delete(job, "payload")
	g, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, h := g.certs["lab"], g.ruleHooks["lab"][0]
	leaf := &x509.Certificate{NotAfter: time.Unix(2000000000, 0)}
	c.pair.Store(&tls.Certificate{Certificate: [][]byte{[]byte("old")}, Leaf: leaf})
	c.baseline = c.fingerprint()
	c.publishChange(g.ruleHooks["lab"])
	if len(h.events) != 0 {
		t.Fatal("unchanged startup chain notified")
	}
	c.pair.Store(&tls.Certificate{Certificate: [][]byte{[]byte("new")}, Leaf: leaf})
	c.publishChange(g.ruleHooks["lab"])
	if len(h.events) != 1 {
		t.Fatal("missing event")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	original := apiClient
	t.Cleanup(func() { apiClient = original })
	apiClient = &http.Client{Transport: dnsTransport(func(r *http.Request) (*http.Response, error) {
		defer cancel()
		if r.URL.Path != "/lab" || r.URL.Query().Get("fp") != c.fingerprint() || r.URL.Query().Get("until") != leaf.NotAfter.UTC().Format(time.RFC3339) {
			t.Error(r.URL)
		}
		return httptest.NewRecorder().Result(), nil
	})}
	g.runRuleHook(ctx, h)
	c.publishChange(g.ruleHooks["lab"])
	if h.latest != h.delivered || len(h.events) != 0 {
		t.Fatal("duplicate or failed delivery")
	}
}
