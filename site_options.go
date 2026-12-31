package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

func loadBasic(s section) ([][sha256.Size]byte, error) {
	if s["basic_secret"] == "" {
		return nil, nil
	}
	login, err := readSecret(s["basic_secret"])
	if err != nil {
		return nil, s.invalid(err.Error())
	}
	expected, err := basicLogins(login)
	if err != nil {
		return nil, s.invalid(err.Error())
	}
	return expected, nil
}

var webRates = []string{"send_kib", "receive_kib", "ip_send_kib", "ip_receive_kib", "stream_send_kib", "stream_receive_kib"}

func (s section) checkSiteOptions() error {
	if _, err := prefixes(s["trusted_proxies"]); err != nil {
		return err
	}
	for _, key := range []string{"real_ip_header", "proto_header"} {
		if v := s[key]; v != "" && (!strings.HasPrefix(strings.ToLower(v), "x-") || len(v) > 64 || strings.Trim(v, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-") != "") {
			return errors.New("自定义来源头请使用 X- 开头的字段名")
		}
	}
	if s["listen_ip"] != "" {
		ip, err := netip.ParseAddr(s["listen_ip"])
		if err != nil || ip.Zone() != "" || ip.Is4In6() || s.webChild() || s.get("family", dual) != dual && ip.Is6() != (s["family"] == ipv6) {
			return errors.New("监听地址与地址族不匹配")
		}
	}
	if err := s.validateOutbound(); err != nil {
		return err
	}
	if s.webChild() && (s["ip_concurrency"] != "" || s["default_site"] == "1" || s["forbidden"] != "" || s["tls_min"] != "" || s["robots"] != "") {
		return errors.New("请在主站设置站点选项")
	}
	for _, key := range webRates {
		if err := s.checkRange(key, 1, 1000000); err != nil {
			return err
		}
		if s.webChild() && s[key] != "" {
			return errors.New("带宽控制请设置在主站")
		}
	}
	for key, max := range map[string]int{"connect_timeout": 120, "cache_kib": 4096, "cache_seconds": 86400, "ip_concurrency": 128, "header_kib": 32} {
		if err := s.checkRange(key, 1, max); err != nil {
			return err
		}
	}
	if (s["ech_secret"] != "" || s["tls_min"] == "1.3") && s["cert"] == "" {
		return errors.New("TLS 或 ECH 选项需要站点证书")
	}
	if s["tls_min"] != "" && s["tls_min"] != "1.2" && s["tls_min"] != "1.3" {
		return errors.New("TLS 版本无效")
	}
	if !slices.Contains([]int{301, 302, 303, 307, 308}, s.number("redirect_status", 307)) {
		return errors.New("重定向状态码无效")
	}
	if s["cache_kib"] != "" && s["action"] != "proxy" {
		return errors.New("缓存仅支持反代")
	}
	for _, v := range strings.Fields(s["indexes"]) {
		if v == "." || v == ".." || strings.ContainsAny(v, "/\\") {
			return errors.New("首页只填文件名")
		}
	}
	for _, v := range strings.Fields(s["forbidden"]) {
		if !validProxyPath(v) {
			return errors.New("禁止路径需要规范绝对路径")
		}
	}
	for _, m := range strings.Fields(strings.ReplaceAll(s["cors_methods"], ",", " ")) {
		if !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, m) {
			return errors.New("跨域方法无效")
		}
	}
	return nil
}
func staticFiles(root *os.Root, s section) http.Handler {
	files := http.FileServerFS(root.FS())
	if s["indexes"] == "" && s["hide_dirs"] != "1" && s["hide_dot"] != "1" {
		return files
	}
	indexes := strings.Fields(s.get("indexes", "index.html"))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := path.Clean("/" + r.URL.Path)
		if s["hide_dot"] == "1" && strings.Contains(name, "/.") {
			http.NotFound(w, r)
			return
		}
		relative := strings.TrimPrefix(name, "/")
		if relative == "" {
			relative = "."
		}
		if info, err := root.Stat(relative); err == nil && info.IsDir() && strings.HasSuffix(r.URL.Path, "/") {
			for _, index := range indexes {
				f, err := root.Open(path.Join(relative, index))
				if err != nil {
					continue
				}
				meta, err := f.Stat()
				if err == nil && meta.Mode().IsRegular() {
					defer f.Close()
					http.ServeContent(w, r, index, meta.ModTime(), f)
					return
				}
				f.Close()
			}
			if s["hide_dirs"] == "1" || s["hide_dot"] == "1" {
				http.NotFound(w, r)
				return
			}
		}
		files.ServeHTTP(w, r)
	})
}
func siteOptions(s section, next http.Handler) http.Handler {
	forbidden := strings.Fields(s["forbidden"])
	headerLimit := s.number("header_kib", 0) * 1024
	if len(forbidden) == 0 && s["tls_min"] != "1.3" && s["robots"] == "" && headerLimit == 0 && s["listen_ip"] == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s["listen_ip"] != "" {
			addr, _ := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
			if addr == nil || !addr.IP.Equal(net.ParseIP(s["listen_ip"])) {
				w.WriteHeader(421)
				return
			}
		}
		if s["tls_min"] == "1.3" && (r.TLS == nil || r.TLS.Version < tls.VersionTLS13) {
			w.WriteHeader(403)
			return
		}
		if headerLimit > 0 {
			size := len(r.Host)
			for key, values := range r.Header {
				for _, v := range values {
					size += len(key) + len(v) + 4
				}
			}
			if size > headerLimit {
				w.WriteHeader(431)
				return
			}
		}
		if len(forbidden) > 0 {
			name := path.Clean(r.URL.Path)
			for _, prefix := range forbidden {
				if name == prefix || strings.HasPrefix(name, prefix+"/") || prefix == "/" {
					w.WriteHeader(403)
					return
				}
			}
		}
		if s["robots"] != "" && r.URL.Path == "/robots.txt" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, s["robots"])
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Only explicitly public, unvarying GETs qualify. Stream everything else,
// including unknown sizes, upgrades and range requests, directly upstream.
type cachedReply struct {
	header http.Header
	body   []byte
	until  time.Time
	size   int
}
type responseCache struct {
	upstream    http.RoundTripper
	mu          sync.Mutex
	entries     map[string]cachedReply
	used, limit int
	ttl         time.Duration
}

func newResponseCache(t http.RoundTripper, s section) *responseCache {
	return &responseCache{upstream: t, entries: map[string]cachedReply{}, limit: s.number("cache_kib", 0) << 10, ttl: time.Duration(s.number("cache_seconds", 60)) * time.Second}
}
func (c *responseCache) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != "GET" || r.Body != nil && r.Body != http.NoBody || r.URL.RawQuery != "" {
		return c.upstream.RoundTrip(r)
	}
	for key := range r.Header {
		switch strings.ToLower(key) {
		case "authorization", "proxy-authorization", "cookie", "range", "upgrade", "cache-control", "pragma", "origin", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since":
			return c.upstream.RoundTrip(r)
		}
	}
	key := r.Host + "\n" + r.URL.String() + "\n" + r.Header.Get("Accept-Encoding")
	c.mu.Lock()
	item, ok := c.entries[key]
	c.mu.Unlock()
	if ok && time.Now().Before(item.until) {
		return &http.Response{StatusCode: 200, Status: "200 OK", Header: item.header.Clone(), ContentLength: int64(len(item.body)), Body: io.NopCloser(bytes.NewReader(item.body)), Request: r}, nil
	}
	resp, err := c.upstream.RoundTrip(r)
	if err != nil || resp.StatusCode != 200 || resp.ContentLength <= 0 || resp.ContentLength > int64(min(c.limit, 256<<10)) || len(resp.Header.Values("Set-Cookie")) > 0 || len(resp.Header.Values("Vary")) > 0 || resp.Header.Get("Age") != "" {
		return resp, err
	}
	public := false
	ttl := c.ttl
	for _, entry := range strings.Split(strings.ToLower(strings.Join(resp.Header.Values("Cache-Control"), ",")), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(entry), "=")
		switch name {
		case "private", "no-cache", "no-store":
			return resp, nil
		case "public":
			public = true
		case "max-age", "s-maxage":
			seconds, err := time.ParseDuration(value + "s")
			if err != nil || seconds <= 0 {
				return resp, nil
			}
			ttl = min(ttl, seconds)
		}
	}
	if !public {
		return resp, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, resp.ContentLength+1))
	resp.Body.Close()
	if err != nil || int64(len(data)) != resp.ContentLength {
		return nil, io.ErrUnexpectedEOF
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	size := len(data) + len(key) + 256
	for k, vs := range resp.Header {
		for _, v := range vs {
			size += len(k) + len(v) + 32
		}
	}
	if size > c.limit {
		return resp, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.entries[key]; ok {
		c.used -= old.size
		delete(c.entries, key)
	}
	for k, v := range c.entries {
		if c.used+size <= c.limit && len(c.entries) < 128 {
			break
		}
		c.used -= v.size
		delete(c.entries, k)
	}
	c.entries[key] = cachedReply{resp.Header.Clone(), data, time.Now().Add(ttl), size}
	c.used += size
	return resp, nil
}

type pace struct {
	mu   sync.Mutex
	next time.Time
	rate int
}

func (p *pace) reserve(n int) time.Time {
	if p.rate == 0 {
		return time.Time{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if now := time.Now(); p.next.Before(now) {
		p.next = now
	}
	p.next = p.next.Add(time.Duration(n) * time.Second / time.Duration(p.rate*1024))
	return p.next
}

type directions struct{ send, receive pace }

func rates(s section, prefix string) *directions {
	return &directions{send: pace{rate: s.number(prefix+"send_kib", 0)}, receive: pace{rate: s.number(prefix+"receive_kib", 0)}}
}

type peerLimit struct {
	*directions
	active int
	last   time.Time
}
type siteLimits struct {
	mu      sync.Mutex
	total   *directions
	clients map[netip.Addr]*peerLimit
	rule    section
}

func newSiteLimits(s section) *siteLimits {
	if s["ip_concurrency"] == "" && !slices.ContainsFunc(webRates, func(key string) bool { return s[key] != "" }) {
		return nil
	}
	return &siteLimits{total: rates(s, ""), clients: map[netip.Addr]*peerLimit{}, rule: s}
}

type pacing struct {
	ctx    context.Context
	limits [3]*pace
}

func (p pacing) wait(n int) error {
	var until time.Time
	for _, l := range p.limits {
		if t := l.reserve(n); t.After(until) {
			until = t
		}
	}
	if d := time.Until(until); d > 0 {
		select {
		case <-p.ctx.Done():
			return p.ctx.Err()
		case <-time.After(d):
		}
	}
	return nil
}

type pacedWriter struct {
	http.ResponseWriter
	pacing
}

func (w pacedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w pacedWriter) Write(data []byte) (int, error) {
	total := 0
	for len(data) > 0 {
		block := data[:min(4096, len(data))]
		if err := w.wait(len(block)); err != nil {
			return total, err
		}
		n, err := w.ResponseWriter.Write(block)
		total += n
		if err != nil {
			return total, err
		}
		if n != len(block) {
			return total, io.ErrShortWrite
		}
		data = data[n:]
	}
	return total, nil
}

type pacedBody struct {
	io.ReadCloser
	pacing
}

func (b pacedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p[:min(len(p), 4096)])
	if n > 0 {
		if e := b.wait(n); e != nil {
			return 0, e
		}
	}
	return n, err
}
func (l *siteLimits) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		ip := remote.Addr().Unmap()
		l.mu.Lock()
		peer := l.clients[ip]
		if peer == nil {
			if len(l.clients) >= 1024 {
				for k, p := range l.clients {
					if p.active == 0 && time.Since(p.last) > time.Minute {
						delete(l.clients, k)
					}
				}
			}
			if len(l.clients) >= 1024 {
				l.mu.Unlock()
				w.WriteHeader(429)
				return
			}
			peer = &peerLimit{directions: rates(l.rule, "ip_")}
			l.clients[ip] = peer
		}
		if peer.active >= l.rule.number("ip_concurrency", 128) {
			l.mu.Unlock()
			w.WriteHeader(429)
			return
		}
		peer.active++
		l.mu.Unlock()
		defer func() { l.mu.Lock(); peer.active--; peer.last = time.Now(); l.mu.Unlock() }()
		stream := rates(l.rule, "stream_")
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = pacedBody{r.Body, pacing{r.Context(), [3]*pace{&l.total.receive, &peer.receive, &stream.receive}}}
		}
		next.ServeHTTP(pacedWriter{w, pacing{r.Context(), [3]*pace{&l.total.send, &peer.send, &stream.send}}}, r)
	})
}

func trustedClient(next http.Handler, raw string) http.Handler {
	networks, _ := prefixes(raw)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !contains(networks, peer.Addr().Unmap()) {
			next.ServeHTTP(w, r)
			return
		}
		hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		ip := peer.Addr().Unmap()
		for i := len(hops) - 1; i >= 0 && contains(networks, ip); i-- {
			addr, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil || addr.Zone() != "" {
				break
			}
			ip = addr.Unmap()
		}
		r.RemoteAddr = netip.AddrPortFrom(ip, peer.Port()).String()
		next.ServeHTTP(w, r)
	})
}
