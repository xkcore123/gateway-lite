package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"qingdu/internal/wanprobe"
)

const waitingForRoute = "等待转发规则就绪"

func (g *gateway) runManualChecks(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-g.forceCheck:
			for _, job := range g.config.all {
				if check := g.checks[job.id()]; check != nil {
					if ctx.Err() != nil {
						return
					}
					check.run(ctx)
				}
			}
			// Coalesce repeated clicks while this batch is still running.
			select {
			case <-g.forceCheck:
			default:
			}
		}
	}
}

type publicCheck struct {
	job, rule   section
	mu          sync.Mutex
	wan         uplink
	target      netip.AddrPort
	backendPort uint16
	revision    uint64
	runRevision uint64
	running     bool
	result      string
}

func (c *publicCheck) setTarget(wan uplink, target netip.AddrPort, backendPort uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wan != wan || c.target != target || c.backendPort != backendPort {
		c.wan, c.target, c.backendPort = wan, target, backendPort
		c.revision++
		c.result = ""
	}
}

func (c *publicCheck) status() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.target.IsValid() {
		if c.wan.addr.IsValid() && c.rule[".type"] == "stun" {
			return "等待 STUN 公网映射和内核规则就绪"
		}
		return waitingForRoute
	}
	addr := c.target.Addr()
	if !wanprobe.PublicAddr(addr) {
		if c.rule[".type"] == "forward" {
			if addr.Is4() && addressScope(addr) != "" {
				return "公网入站需上游端口映射 · 当前 WAN IPv4 无法直接检测"
			}
			return "当前 WAN 没有可直接检测的公网地址"
		}
		return "STUN 返回的地址不具备公网可路由性"
	}
	if c.running && c.runRevision == c.revision {
		return "正在检测 · " + c.target.String()
	}
	if c.result == "" {
		return "待检测 · " + c.target.String()
	}
	return c.result
}

func (c *publicCheck) begin() (wanprobe.Target, uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running || c.target.Port() == 0 || !wanprobe.PublicAddr(c.target.Addr()) {
		return wanprobe.Target{}, 0, false
	}
	c.running, c.result = true, ""
	c.runRevision = c.revision
	return wanprobe.Target{Protocol: c.rule["proto"], Address: c.target}, c.revision, true
}

func (c *publicCheck) run(ctx context.Context) error {
	target, revision, ok := c.begin()
	if !ok {
		return errors.New("检测正在运行或目标尚未就绪")
	}
	result := ""
	secret, err := readSecret(c.job["secret"])
	if err == nil {
		result, err = requestProbe(ctx, c.job["endpoint"], secret, target)
	}
	if err != nil {
		result = "探测请求失败 · " + err.Error()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running = false
	if c.revision == revision && ctx.Err() == nil {
		c.result = time.Now().Format("01-02 15:04:05") + " · " + target.Address.String() + " · " + result
	} else {
		return errors.New("检测目标已变化")
	}
	if err != nil || strings.HasPrefix(result, "未确认") {
		return errors.New(result)
	}
	return nil
}

func requestProbe(ctx context.Context, endpoint, secret string, target wanprobe.Target) (string, error) {
	if !wanprobe.ValidToken(secret) {
		return "", errors.New("探测令牌格式无效")
	}
	var id [16]byte
	rand.Read(id[:])
	want := wanprobe.Request{Version: wanprobe.Version, ID: hex.EncodeToString(id[:]), Target: target}
	body, err := json.Marshal(want)
	if err != nil {
		return "", err
	}
	run, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(run, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", errors.New("探测地址无效")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+secret)
	data, err := fetch(req, wanprobe.MaxMessage)
	if err != nil {
		return "", err
	}
	var response wanprobe.Response
	if json.Unmarshal(data, &response) != nil || response.Request != want {
		return "", errors.New("探测响应与请求不匹配")
	}
	switch response.Result {
	case wanprobe.Reachable:
		if target.Protocol == "udp" {
			return "公网可达 · UDP 回显已验证", nil
		}
		return "公网可达 · TCP 握手成功", nil
	case wanprobe.NoReply:
		if target.Protocol == "udp" {
			return "未确认可达 · 未收到匹配的 UDP 回显", nil
		}
		return "未确认可达 · TCP 握手失败", nil
	}
	return "", errors.New("探测响应状态无效")
}
