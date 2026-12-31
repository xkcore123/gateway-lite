package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"os"
	"strings"
	"time"
)

const pending = "正在处理"
const dnsSocket = runDir + "/dns.sock"

type manualRequest struct {
	Action string
	Name   string
}

func (r manualRequest) command() string {
	switch r.Action {
	case "preview", "sync":
		return "dns"
	case "renew":
		return "cert"
	case "stun", "webhook", "job":
		return "test"
	}
	return ""
}

func (r manualRequest) valid() bool {
	return r.command() != "" && identifier.MatchString(r.Name)
}

// rpcd only submits a rule name. The daemon uses the currently applied config
// and serializes manual actions with the corresponding scheduled worker.
func submitManualRequest(action, name string) error {
	r := manualRequest{action, name}
	if !r.valid() {
		return errors.New("操作或规则名无效")
	}
	c, err := net.DialTimeout("unix", dnsSocket, time.Second)
	if err != nil {
		return errors.New("请先启用轻渡并应用规则")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if err := json.NewEncoder(c).Encode(r); err != nil {
		return err
	}
	var problem string
	if err := json.NewDecoder(c).Decode(&problem); err != nil {
		return err
	}
	if problem != "" {
		return errors.New(problem)
	}
	return nil
}

func (g *gateway) serveManualRequests(ctx context.Context) {
	os.Remove(dnsSocket)
	l, err := net.Listen("unix", dnsSocket)
	if err != nil {
		log.Printf("手动操作不可用: %v", err)
		return
	}
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(time.Second))
		var r manualRequest
		problem := "请选择已生效的规则"
		if json.NewDecoder(io.LimitReader(c, 256)).Decode(&r) == nil && ctx.Err() == nil {
			problem = g.enqueueManual(r)
		}
		json.NewEncoder(c).Encode(problem)
		c.Close()
	}
}

func (g *gateway) enqueueManual(r manualRequest) string {
	queue := g.manualDNS
	kind := "ddns"
	switch r.Action {
	case "renew":
		queue, kind = g.manualCert, "cert"
	case "stun":
		queue, kind = g.manualTest, "stun"
	case "job":
		queue, kind = g.manualTest, "job"
	case "webhook":
		queue, kind = g.manualTest, "job"
		if g.config.byName[r.Name]["action"] != "webhook" {
			return "请选择已生效的 Webhook"
		}
	}
	if !r.valid() || g.config.byName[r.Name][".type"] != kind {
		return "请选择已生效的对应规则"
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if c := g.certs[r.Name]; c != nil && c.checking {
		return "证书正在检查或续签"
	}
	if g.manualResults[r.Name] == pending {
		return "此规则已有手动任务正在处理"
	}
	select {
	case queue <- r:
		if g.manualResults == nil {
			g.manualResults = make(map[string]string)
		}
		g.manualResults[r.Name] = pending
		notify(g.manualChanged)
		return ""
	default:
		return "手动任务队列已满，请稍后重试"
	}
}

// Manual deliveries are one-shot. They never advance an automatic event's
// delivery cursor or alter its retry schedule.
func (g *gateway) testWebhook(ctx context.Context, s section) error {
	name := s["mapping"]
	switch s["schedule"] {
	case "@ddns":
		for _, h := range g.ruleHooks[name] {
			if h.job.id() == s.id() {
				h.mu.Lock()
				event := h.latest
				h.mu.Unlock()
				if event != (ruleEvent{}) {
					return deliverWebhook(ctx, s, g.eventValues(g.config.byName[name], event))
				}
			}
		}
		return errors.New("等待首次 DDNS 结果")
	case "@cert":
		pair := g.certs[name].pair.Load()
		if pair == nil || pair.Leaf == nil || len(pair.Certificate) == 0 {
			return errors.New("等待证书加载")
		}
		event := ruleEvent{value: chainFingerprint(pair), expires: pair.Leaf.NotAfter.UTC().Format(time.RFC3339)}
		return deliverWebhook(ctx, s, g.eventValues(g.config.byName[name], event))
	default:
		return g.sendWebhook(ctx, s, g.mapping(name))
	}
}

func (g *gateway) runTests(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-g.manualTest:
			s := g.config.byName[req.Name]
			result := "Webhook 测试已送达"
			if req.Action == "job" {
				result = "任务已执行"
				var err error
				switch s["action"] {
				case "mail":
					addr := g.mapping(s["mapping"])
					if !addr.IsValid() {
						err = errors.New("等待 STUN 映射")
					} else {
						err = g.sendMail(ctx, s, addr)
					}
				case "webhook":
					err = g.testWebhook(ctx, s)
					g.recordHook(s, "手动", err)
				default:
					err = g.job(ctx, s)
				}
				if err != nil {
					result = err.Error()
				}
			} else if req.Action == "stun" {
				result = g.testServers(ctx, s)
			} else {
				err := g.testWebhook(ctx, s)
				g.recordHook(s, "手动", err)
				if err != nil {
					result = "Webhook 测试 · " + err.Error()
				}
			}
			g.mu.Lock()
			g.manualResults[req.Name] = time.Now().Format("15:04:05") + " · " + result
			g.mu.Unlock()
			notify(g.manualChanged)
		}
	}
}

func (g *gateway) runDNSRequest(ctx context.Context, r manualRequest, records []section, states []updateState) {
	s := g.config.byName[r.Name]
	batch := updateBatch{started: time.Now(), forceDNS: true}
	var result string
	if r.Action == "preview" {
		_, value, err := g.dnsValue(ctx, s, g.dnsEndpoint(s), &batch)
		if err != nil {
			value = err.Error()
		}
		result = "取址试跑 · " + value
		if (s["source"] == "https4" || s["source"] == "https6") && len(strings.Fields(s["lookup"])) > 1 {
			var outcomes []string
			probe, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			urls := strings.Fields(s["lookup"])
			for i, raw := range urls {
				single := maps.Clone(s)
				single["lookup"] = raw
				run, stop := context.WithTimeout(probe, 15*time.Second/time.Duration(len(urls)))
				ip := g.address(run, single, &batch)
				stop()
				status := "无有效应答"
				if ip.IsValid() {
					status = ip.String()
				}
				outcomes = append(outcomes, fmt.Sprintf("%d · %s", i+1, status))
			}
			result += " ｜ " + strings.Join(outcomes, " ｜ ")
		}
	} else {
		for i, record := range records {
			if record.id() == r.Name {
				states[i] = g.runUpdate(ctx, s, states[i], &batch)
				break
			}
		}
	}
	g.mu.Lock()
	if r.Action == "sync" {
		result = "手动同步 · " + g.notes[r.Name]
	}
	g.manualResults[r.Name] = time.Now().Format("15:04:05") + " · " + result
	g.mu.Unlock()
	notify(g.manualChanged)
}
