package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/libinjection-go"
)

const maxClients = 2048

// Limit concurrent buffering across all sites, including hot reload overlap.
var inspections = make(chan struct{}, 8)

type inspector func(*http.Request, []byte) string
type client struct {
	second, window, until int64
	requests, hits        int
}
type policy struct {
	name                       string
	ipv6Prefix                 int
	observe                    bool
	allow, deny                []netip.Prefix
	path, agent                *regexp.Regexp
	rps, threshold, ban, limit int
	inspect                    inspector
	mu                         sync.Mutex
	clients                    map[netip.Addr]*client
	lastSweep                  int64
}

func prefixes(raw string) ([]netip.Prefix, error) {
	var result []netip.Prefix
	for _, part := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		if a, err := netip.ParseAddr(part); err == nil {
			result = append(result, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, errors.New("IP 或 CIDR 无效")
		}
		result = append(result, p)
	}
	return result, nil
}
func contains(list []netip.Prefix, ip netip.Addr) bool {
	for _, p := range list {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
func compilePolicy(s section) (*policy, error) {
	p := &policy{name: s.id(), observe: s["mode"] == "observe", rps: s.number("rate", 30), threshold: s.number("hits", 6), ban: s.number("ban", 300), limit: s.number("body", 128), clients: make(map[netip.Addr]*client)}
	if p.rps < 0 || p.rps > 100000 || p.threshold < 0 || p.threshold > 10000 || p.ban < 1 || p.ban > 86400 || p.limit < 0 || p.limit > 512 {
		return nil, s.invalid("限流、封禁或请求体大小超出范围")
	}
	p.ipv6Prefix = s.number("ipv6_prefix", 128)
	if p.ipv6Prefix < 32 || p.ipv6Prefix > 128 {
		return nil, s.invalid("IPv6 汇总长度为 32～128")
	}
	p.limit *= 1024
	var err error
	if p.allow, err = prefixes(s["allow"]); err != nil {
		return nil, s.invalid(err.Error())
	}
	if p.deny, err = prefixes(s["deny"]); err != nil {
		return nil, s.invalid(err.Error())
	}
	for key, dst := range map[string]**regexp.Regexp{"path": &p.path, "agent": &p.agent} {
		if raw := s[key]; raw != "" {
			if len(raw) > 512 {
				return nil, s.invalid("正则表达式过长")
			}
			*dst, err = regexp.Compile("(?i)" + raw)
			if err != nil {
				return nil, s.invalid(key + " 正则表达式无效")
			}
		}
	}
	switch s.get("engine", "lite") {
	case "filter":
		p.inspect = func(*http.Request, []byte) string { return "" }
		p.limit = 0
	case "lite":
		p.inspect = inspectLite
	case "crs":
		p.inspect, err = crsInspector()
		if err != nil {
			return nil, s.invalid(err.Error())
		}
	default:
		return nil, s.invalid("WAF 引擎无效")
	}
	return p, nil
}
func (p *policy) check(ip netip.Addr, now int64, hit bool) string {
	if contains(p.deny, ip) || (len(p.allow) > 0 && !contains(p.allow, ip)) {
		return "IP 访问限制"
	}
	if p.rps == 0 && p.threshold == 0 {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if ip.Is6() && p.ipv6Prefix > 0 && p.ipv6Prefix < 128 {
		ip = netip.PrefixFrom(ip, p.ipv6Prefix).Masked().Addr()
	}
	c := p.clients[ip]
	if c == nil {
		if now-p.lastSweep >= 15 {
			for k, old := range p.clients {
				if old.until <= now && now-old.second > 60 {
					delete(p.clients, k)
				}
			}
			p.lastSweep = now
		}
		if len(p.clients) >= maxClients {
			return "客户端容量上限"
		}
		c = &client{}
		p.clients[ip] = c
	}
	if now < c.until {
		return "临时封禁"
	}
	if now != c.second {
		c.second = now
		c.requests = 0
	}
	if !hit {
		c.requests++
		if p.rps == 0 || c.requests <= p.rps {
			return ""
		}
	}
	if now-c.window >= 60 {
		c.hits = 0
		c.window = now
	}
	c.hits++
	if p.threshold > 0 && c.hits >= p.threshold && !p.observe {
		c.until = now + int64(p.ban)
		c.hits = 0
	}
	return "请求频率过高"
}
func (p *policy) review(r *http.Request) (string, int) {
	if p.path != nil && p.path.MatchString(r.URL.Path) {
		return "路径规则", 403
	}
	if p.agent != nil && p.agent.MatchString(r.UserAgent()) {
		return "User-Agent 规则", 403
	}
	if p.limit > 0 && r.ContentLength > int64(p.limit) {
		return "请求体超限", 413
	}
	select {
	case inspections <- struct{}{}:
		defer func() { <-inspections }()
	default:
		return "检查繁忙", 503
	}
	var body []byte
	if p.limit > 0 && r.Body != nil && r.Body != http.NoBody {
		if enc := r.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
			return "不支持压缩请求体", 415
		}
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, int64(p.limit)+1))
		if err != nil {
			return "请求体读取失败", 400
		}
		if len(body) > p.limit {
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(body), r.Body), r.Body}
			return "请求体超限", 413
		}
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.Trailer = nil
	}
	return p.inspect(r, body), 403
}
func (p *policy) wrap(g *gateway, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		ip, err := netip.ParseAddr(host)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		ip = ip.Unmap()
		now := time.Now().Unix()
		reason := p.check(ip, now, false)
		code := 403
		if reason == "请求频率过高" {
			code = 429
		}
		if reason == "" {
			reason, code = p.review(r)
			if reason != "" && code != 503 {
				p.check(ip, now, true)
			}
		}
		if reason != "" {
			if p.observe && code != 400 && code != 503 {
				g.observed.Add(1)
				g.note(p.name, "观察 · "+reason)
			} else {
				g.blocked.Add(1)
				g.note(p.name, fmt.Sprintf("拦截 %d · %s", code, reason))
				w.WriteHeader(code)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
func inspectValue(v string) string {
	if strings.Contains(v, "%") {
		if d, err := url.PathUnescape(v); err == nil {
			v = d
		}
	}
	clean := strings.ReplaceAll(v, `\`, "/")
	if strings.Contains(v, "\x00") || strings.Contains("/"+clean+"/", "/../") {
		return "路径穿越"
	}
	if libinjection.IsXSS(v) {
		return "XSS"
	}
	if ok, _ := libinjection.IsSQLi(v); ok {
		return "SQL 注入"
	}
	return ""
}
func inspectFields(raw string) string {
	if raw == "" {
		return ""
	}
	if strings.Count(raw, "&") > 512 {
		return "参数过多"
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "参数编码异常"
	}
	for k, list := range values {
		if reason := inspectValue(k); reason != "" {
			return reason
		}
		for _, v := range list {
			if reason := inspectValue(v); reason != "" {
				return reason
			}
		}
	}
	return ""
}
func inspectLite(r *http.Request, body []byte) string {
	if reason := inspectValue(r.URL.Path); reason != "" {
		return reason
	}
	if reason := inspectFields(r.URL.RawQuery); reason != "" {
		return reason
	}
	for _, cookie := range r.Cookies() {
		if reason := inspectValue(cookie.Value); reason != "" {
			return reason
		}
	}
	if len(body) == 0 {
		return ""
	}
	kind := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	switch {
	case kind == "application/x-www-form-urlencoded":
		return inspectFields(string(body))
	case kind == "application/json" || strings.HasSuffix(kind, "+json"):
		d := json.NewDecoder(bytes.NewReader(body))
		for {
			tok, err := d.Token()
			if err == io.EOF {
				return ""
			}
			if err != nil {
				return "JSON 格式异常"
			}
			if v, ok := tok.(string); ok {
				if reason := inspectValue(v); reason != "" {
					return reason
				}
			}
		}
	default:
		return inspectValue(string(body))
	}
}
