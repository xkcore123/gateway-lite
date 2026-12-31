package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"
)

var webhookField = regexp.MustCompile("[{]([a-zA-Z0-9_]+)[}]")

// Expand shared settings before validation and reload comparisons.
var sharedHookKeys = []string{"endpoint", "method", "headers", "payload", "secret", "outbound", "proxy", "proxy_secret", "timeout", "success", "retries", "retry_interval", "optional_fields"}

func (s section) webhookTemplate(main section) (section, error) {
	mode := s["hook_template"]
	if mode == "" {
		return s, nil
	}
	job := maps.Clone(s)
	if mode == "shared" {
		for _, key := range sharedHookKeys {
			job[key] = main["hook_"+key]
		}
		return job, nil
	}
	if mode == "global" {
		if main["hook_payload"] == "" {
			return nil, s.invalid("请先在「网关设置 → Webhook 模板」填写共享请求体")
		}
		job["payload"] = main["hook_payload"]
		return job, nil
	}
	if s.get("method", "POST") != "POST" || s["payload"] == "" {
		return nil, s.invalid("消息模板需要 POST 和消息正文")
	}
	h := make(http.Header)
	if webhookHeaders(h, s["headers"]) != nil {
		return nil, s.invalid("请检查消息模板的请求头")
	}
	if h.Get("Content-Type") == "" {
		job["headers"] += "\nContent-Type: application/json"
	} else if !strings.EqualFold(strings.TrimSpace(strings.SplitN(h.Get("Content-Type"), ";", 2)[0]), "application/json") {
		return nil, s.invalid("消息模板需要 application/json")
	}
	var payload any
	switch mode {
	case "wecom", "dingtalk":
		payload = map[string]any{"msgtype": "text", "text": map[string]string{"content": s["payload"]}}
	case "feishu":
		payload = map[string]any{"msg_type": "text", "content": map[string]string{"text": s["payload"]}}
	default:
		return nil, s.invalid("未知的 Webhook 模板")
	}
	raw, _ := json.Marshal(payload)
	job["payload"] = string(raw)
	return job, nil
}

func (s section) validateProxy() error {
	if secret := s["proxy_secret"]; secret != "" && (s["proxy"] == "" || !identifier.MatchString(secret)) {
		return errors.New("代理认证需要代理地址和有效凭据文件名")
	}
	if raw := s["proxy"]; raw != "" {
		proxy, err := url.Parse(raw)
		if err != nil || proxy.Hostname() == "" || proxy.User != nil || proxy.RawQuery != "" || proxy.Fragment != "" || proxy.Path != "" || (proxy.Scheme != "http" && proxy.Scheme != "https" && proxy.Scheme != "socks5") {
			return errors.New("代理请填写 http、https 或 socks5 的主机及端口")
		}
		if port, err := strconv.ParseUint(proxy.Port(), 10, 16); err != nil || port == 0 {
			return errors.New("代理端口无效")
		}
	}
	return nil
}

func (s section) proxyURL() (*url.URL, error) {
	if err := s.validateProxy(); err != nil {
		return nil, err
	}
	proxy, err := url.Parse(s["proxy"])
	if err != nil {
		return nil, errors.New("代理地址无效")
	}
	if name := s["proxy_secret"]; name != "" {
		login, err := readSecret(name)
		if err != nil {
			return nil, err
		}
		user, password, ok := strings.Cut(login, ":")
		if !ok || user == "" || password == "" || strings.ContainsAny(login, "\r\n") || len(user) > 255 || len(password) > 255 {
			return nil, errors.New("代理凭据应为单行 用户名:密码，每项最多 255 字节")
		}
		proxy.User = url.UserPassword(user, password)
	}
	return proxy, nil
}

func (c *settings) validateWebhook(s section) error {
	if err := s.validateOutbound(); err != nil {
		return err
	}
	optional := strings.Fields(s["optional_fields"])
	for _, field := range optional {
		if field == "{secret}" || webhookField.FindString(field) != field {
			return errors.New("可忽略变量须为带花括号的非凭据变量")
		}
	}
	if err := s.checkRange("timeout", 1, 15); err != nil {
		return err
	}
	if err := s.checkRange("retry_interval", 1, 3600); err != nil {
		return err
	}
	if err := s.checkRange("retries", 0, 20); err != nil {
		return err
	}
	if len(s["success"]) > 256 || strings.ContainsAny(s["success"], "\r\n") {
		return errors.New("成功字符串限单行 256 字节")
	}
	callback := s[".type"] == "ddns" && s["provider"] == "callback"
	dns := s["schedule"] == "@ddns"
	cert := s["schedule"] == "@cert"
	if cert {
		if c.byName[s["mapping"]][".type"] != "cert" {
			return errors.New("请选择已启用的证书")
		}
	} else if dns {
		if c.byName[s["mapping"]][".type"] != "ddns" {
			return errors.New("请选择已启用的动态域名规则")
		}
	} else if !callback && (s["mapping"] != "" || s["schedule"] == "@stun") {
		if c.byName[s["mapping"]][".type"] != "stun" {
			return errors.New("请选择已启用的 STUN 规则")
		}
	}
	switch s.get("method", "POST") {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD":
	default:
		return errors.New("Webhook 方法无效")
	}
	endpoint := s["endpoint"]
	u, err := url.Parse(endpoint)
	if err != nil || !webURL(endpoint) || strings.ContainsAny(u.Host, "{}") || strings.Contains(endpoint, "#") {
		return errors.New("请填写固定主机名的 HTTP 或 HTTPS Webhook 地址")
	}
	if u.Scheme == "http" {
		ip, e := netip.ParseAddr(u.Hostname())
		if e != nil || ip.Is4In6() || ip.Zone() != "" || !(ip.IsPrivate() || ip.IsLoopback()) {
			return errors.New("HTTP 仅可使用内网或回环 IP，其他地址请使用 HTTPS")
		}
	}
	if u.Port() != "" {
		if n, e := strconv.ParseUint(u.Port(), 10, 16); e != nil || n == 0 {
			return errors.New("Webhook 端口无效")
		}
	}
	if len(endpoint) > 4096 || len(s["headers"]) > 8192 || len(s["payload"]) > 32768 {
		return errors.New("Webhook 模板过长")
	}
	for _, template := range []string{endpoint, s["headers"], s["payload"]} {
		for _, field := range webhookField.FindAllString(template, -1) {
			if slices.Contains(optional, field) {
				continue
			}
			if callback && field != "{secret}" {
				switch field {
				case "{rule}", "{host}", "{type}", "{value}":
					continue
				default:
					return errors.New("自定义 DNS 请求含未知变量")
				}
			}
			switch field {
			case "{secret}":
				if !identifier.MatchString(s.hookSecret()) {
					return errors.New("请填写 Webhook 凭据文件名")
				}
			case "{fingerprint}", "{expires}":
				if !cert {
					return errors.New("证书变量需要 @cert 触发")
				}
			case "{host}", "{type}", "{value}", "{status}", "{error}":
				if !dns {
					return errors.New("动态域名变量需要 @ddns 触发")
				}
			case "{ip}", "{port}", "{addr}", "{proto}", "{rule}":
				if cert && field != "{rule}" {
					return errors.New("证书回调不支持映射变量")
				}
				if dns && field != "{rule}" {
					return errors.New("动态域名回调请使用 {value} 获取记录内容")
				}
				if s["mapping"] == "" {
					return errors.New("使用映射变量时请选择 STUN 规则")
				}
			default:
				return errors.New("Webhook 模板含未知变量")
			}
		}
	}
	headers := make(http.Header)
	if err := webhookHeaders(headers, s["headers"]); err != nil {
		return err
	}
	// Reject malformed JSON while saving, before a real mapping is available.
	_, err = webhookPayload(s["payload"], headers.Get("Content-Type"), map[string]string{"{port}": "12345"})
	return err
}

func webhookHeaders(h http.Header, raw string) error {
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		if !ok || !httpguts.ValidHeaderFieldName(key) || !httpguts.ValidHeaderFieldValue(value) {
			return errors.New("Webhook 请求头应每行填写一个 名称: 值")
		}
		switch http.CanonicalHeaderKey(key) {
		case "Host", "Content-Length", "Transfer-Encoding", "Connection", "Trailer", "Upgrade":
			return errors.New("Webhook 不支持手动指定主机和传输控制头")
		}
		h.Add(key, value)
	}
	return nil
}

func webhookPayload(template, contentType string, values map[string]string) (string, error) {
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	asJSON := mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
	body := webhookField.ReplaceAllStringFunc(template, func(key string) string {
		v := values[key]
		switch {
		case asJSON:
			// Insert escaped string contents. A numeric {port} can also stand alone.
			b, _ := json.Marshal(v)
			return string(b[1 : len(b)-1])
		case mediaType == "application/x-www-form-urlencoded":
			return url.QueryEscape(v)
		default:
			return v
		}
	})
	if asJSON && template != "" && !json.Valid([]byte(body)) {
		return "", errors.New("Webhook 请求体须为有效 JSON，字符串变量请加双引号")
	}
	return body, nil
}

func (g *gateway) sendWebhook(ctx context.Context, s section, mapped netip.AddrPort) error {
	name := s["mapping"]
	if name == "" {
		return deliverWebhook(ctx, s, map[string]string{})
	}
	if !mapped.IsValid() {
		return errors.New("等待 STUN 映射")
	}
	return deliverWebhook(ctx, s, map[string]string{
		"{rule}": name, "{proto}": g.config.byName[name]["proto"],
		"{ip}": mapped.Addr().String(), "{port}": strconv.Itoa(int(mapped.Port())), "{addr}": mapped.String(),
	})
}

func (s section) hookSecret() string {
	if s[".type"] == "ddns" {
		return s["api_secret"]
	}
	return s["secret"]
}

func (s section) validateOutbound() error {
	switch s["outbound"] {
	case "", "tcp4", "tcp6":
		return s.validateProxy()
	}
	return errors.New("出站网络须为 tcp4 或 tcp6")
}

func (s section) outboundClient() (*http.Client, error) {
	if s["proxy"] == "" && s["outbound"] == "" {
		return apiClient, nil
	}
	t := &http.Transport{DisableKeepAlives: true}
	if s["proxy"] != "" {
		proxy, err := s.proxyURL()
		if err != nil {
			return nil, err
		}
		t.Proxy = http.ProxyURL(proxy)
	}
	if network := s["outbound"]; network != "" {
		t.DialContext = lookupClient(network).Transport.(*http.Transport).DialContext
	}
	return &http.Client{Transport: t, Timeout: apiClient.Timeout, CheckRedirect: apiClient.CheckRedirect}, nil
}

func deliverWebhook(ctx context.Context, s section, values map[string]string) error {
	if strings.Contains(s["endpoint"]+s["headers"]+s["payload"], "{secret}") {
		secret, err := readSecret(s.hookSecret())
		if err != nil {
			return err
		}
		if strings.ContainsAny(secret, "\r\n") {
			return errors.New("Webhook 凭据须为单行")
		}
		values["{secret}"] = secret
	}
	header := make(http.Header)
	raw := webhookField.ReplaceAllStringFunc(s["headers"], func(key string) string { return values[key] })
	if err := webhookHeaders(header, raw); err != nil {
		return err
	}
	body, err := webhookPayload(s["payload"], header.Get("Content-Type"), values)
	if err != nil {
		return err
	}
	path, query, hasQuery := strings.Cut(s["endpoint"], "?")
	endpoint := webhookField.ReplaceAllStringFunc(path, func(key string) string { return url.PathEscape(values[key]) })
	if hasQuery {
		endpoint += "?" + webhookField.ReplaceAllStringFunc(query, func(key string) string { return url.QueryEscape(values[key]) })
	}
	run, cancel := context.WithTimeout(ctx, time.Duration(s.number("timeout", 5))*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(run, s.get("method", "POST"), endpoint, strings.NewReader(body))
	if err != nil {
		return errors.New("Webhook 请求无效")
	}
	req.Header = header
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "Qingdu/"+version)
	}
	client, err := s.outboundClient()
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("Webhook 连接失败或超时")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("Webhook HTTP %d", resp.StatusCode)
	}
	if want := s["success"]; want != "" {
		ack, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
		if err != nil || !strings.Contains(string(ack), want) {
			return errors.New("响应正文前 16 KiB 未匹配成功字符串")
		}
	} else {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	}
	return nil
}

type ruleEvent struct {
	value, failure, expires string
}

type ruleHook struct {
	mu        sync.Mutex // Protect latest while a manual test reads it.
	job       section
	events    chan ruleEvent
	latest    ruleEvent
	readyAt   time.Time
	delivered ruleEvent // Owned by runRuleHook until stop waits for it.
}

// Each rule has one producer. Keep only the newest pending result per job.
func (h *ruleHook) publish(event ruleEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if event == h.latest {
		return
	}
	h.latest = event
	if delay := h.job.jobDelay(); delay > 0 && event != (ruleEvent{}) {
		h.readyAt = time.Now().Add(delay)
	} else {
		h.readyAt = time.Time{}
	}
	select {
	case <-h.events:
	default:
	}
	h.events <- event
}

func (s section) retryDelay() time.Duration {
	seconds := 10
	if s[".type"] == "ddns" {
		seconds = 60
	}
	return time.Duration(s.number("retry_interval", seconds)) * time.Second
}

func (s section) retriesExhausted(failures int) bool {
	return s["retries"] != "" && failures > s.number("retries", 0)
}

func (g *gateway) eventValues(rule section, event ruleEvent) map[string]string {
	if rule[".type"] == "cert" {
		return map[string]string{"{rule}": rule.id(), "{fingerprint}": event.value, "{expires}": event.expires}
	}
	status := "success"
	if event.failure != "" {
		status = "error"
	}
	return map[string]string{
		"{rule}": rule.id(), "{host}": rule["host"], "{type}": g.config.recordType(rule),
		"{value}": event.value, "{status}": status, "{error}": event.failure,
	}
}

func (g *gateway) runRuleHook(ctx context.Context, h *ruleHook) {
	rule := g.config.byName[h.job["mapping"]]
	var event ruleEvent
	var retry <-chan time.Time
	attempt := 0
	for {
		select {
		case <-ctx.Done():
			return
		case event = <-h.events:
			attempt = 0
		case <-retry:
			// A new result supersedes an old retry even if both became ready.
			select {
			case event = <-h.events:
				attempt = 0
			default:
			}
		}
		retry = nil
		h.mu.Lock()
		latest, readyAt := h.latest, h.readyAt
		h.mu.Unlock()
		if latest != event {
			continue
		}
		if delay := time.Until(readyAt); delay > 0 {
			g.note(h.job.id(), "等待延时执行 · "+readyAt.Format("15:04:05"))
			retry = time.After(delay)
			continue
		}
		if h.job["action"] == "script" {
			if event.value == "" {
				g.note(h.job.id(), "等待 STUN 映射")
			} else if g.mapping(rule.id()).String() == event.value && ctx.Err() == nil {
				g.runJob(ctx, h.job, 0, "")
			}
			h.delivered = event
			continue
		}
		values := g.eventValues(rule, event)
		status := values["{status}"]
		if rule[".type"] == "cert" {
			status = "证书已变更"
		}
		err := deliverWebhook(ctx, h.job, values)
		g.recordHook(h.job, "事件", err)
		if err != nil {
			message := time.Now().Format("01-02 15:04:05") + " · " + err.Error()
			attempt++
			if h.job.retriesExhausted(attempt) {
				g.note(h.job.id(), message+" · 已达重试上限")
				continue
			}
			g.note(h.job.id(), message+" · 等待重试")
			retry = time.After(h.job.retryDelay())
			continue
		}
		h.delivered = event
		g.note(h.job.id(), time.Now().Format("01-02 15:04:05")+" · Webhook 已送达 · "+status)
	}
}

// A failed delivery never advances the cursor. An expired mapping clears it,
// so a later rebind to the same endpoint is announced again.
func (g *gateway) updateNotification(ctx context.Context, s section, addr netip.AddrPort) error {
	if !addr.IsValid() {
		delete(g.published, s.id())
		g.note(s.id(), "等待 STUN 映射")
		return nil
	}
	send, result := g.sendWebhook, "Webhook 已送达"
	if s["action"] == "mail" {
		send, result = g.sendMail, "邮件服务器已接收"
	}
	last := g.published[s.id()]
	if last.mapped != addr {
		err := send(ctx, s, addr)
		if s["action"] == "webhook" {
			g.recordHook(s, "映射", err)
		}
		if err != nil {
			return err
		}
		last = observation{name: s.id(), mapped: addr, at: time.Now()}
		g.published[s.id()] = last
	}
	g.note(s.id(), last.at.Format("01-02 15:04:05")+" · "+result)
	return nil
}
