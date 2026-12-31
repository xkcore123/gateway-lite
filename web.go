package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/netutil"
)

type bufferPool struct{ sync.Pool }

func (p *bufferPool) Get() []byte {
	if v := p.Pool.Get(); v != nil {
		return v.([]byte)
	}
	return make([]byte, 32<<10)
}
func (p *bufferPool) Put(b []byte) { p.Pool.Put(b) }

var proxyBuffers bufferPool
var transport = &http.Transport{
	DialContext:       (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	ForceAttemptHTTP2: true, MaxIdleConns: 32, MaxIdleConnsPerHost: 6, MaxConnsPerHost: 64,
	IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
	MaxResponseHeaderBytes: 64 << 10, DisableCompression: true,
}
var discard = log.New(io.Discard, "", 0)

func (g *gateway) siteHandler(s section) (http.Handler, io.Closer, error) {
	switch s["action"] {
	case "redirect":
		return http.RedirectHandler(s["upstream"], s.number("redirect_status", http.StatusTemporaryRedirect)), nil, nil
	case "text":
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, s["text"])
		}), nil, nil
	case "static":
		dir, err := os.OpenRoot("/srv/qingdu/" + s["directory"])
		if err != nil {
			return nil, nil, s.invalid("无法打开静态目录")
		}
		return staticFiles(dir, s), dir, nil
	}
	targets, err := s.webTargets()
	if err != nil {
		return nil, nil, err
	}
	headers, err := proxyHeaders(s)
	if err != nil {
		return nil, nil, err
	}
	response, err := responseHeaders(s)
	if err != nil {
		return nil, nil, err
	}
	upstream := transport
	var resource io.Closer
	if timeout := time.Duration(s.number("header_timeout", 30)) * time.Second; timeout != transport.ResponseHeaderTimeout || s["proxy"] != "" || s["connect_timeout"] != "" || s["outbound"] != "" || s["no_keepalive"] == "1" || s["grpc"] == "1" {
		upstream = transport.Clone()
		if s["grpc"] == "1" {
			upstream.Protocols = new(http.Protocols)
			upstream.Protocols.SetHTTP2(true)
			upstream.Protocols.SetUnencryptedHTTP2(true)
		}
		upstream.DisableKeepAlives = s["no_keepalive"] == "1"
		dialer := net.Dialer{Timeout: time.Duration(s.number("connect_timeout", 5)) * time.Second, KeepAlive: 30 * time.Second}
		upstream.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, s.get("outbound", network), addr)
		}
		upstream.ResponseHeaderTimeout = timeout
		if s["proxy"] != "" {
			proxy, err := s.proxyURL()
			if err != nil {
				return nil, nil, s.invalid(err.Error())
			}
			upstream.Proxy = http.ProxyURL(proxy)
		}
		resource = siteTransport{upstream}
	}
	var health *upstreamHealth
	if s["health_path"] != "" {
		if g.health == nil {
			g.health = make(map[string]*upstreamHealth)
		}
		health = g.health[s.id()]
		if health == nil {
			health = &upstreamHealth{targets: targets, path: s["health_path"], headers: headers, transport: upstream}
			if s["preserve"] == "1" {
				health.host = s["host"]
				if s.webChild() {
					health.host = g.config.byName[s["mapping"]]["host"]
				}
			}
			g.health[s.id()] = health
		}
	}
	prefix := ""
	managedCORS := s["cors_origins"] != ""
	if s.webChild() {
		prefix = s["path"]
		managedCORS = g.config.byName[s["mapping"]]["cors_origins"] != ""
	}
	var roundTripper http.RoundTripper = upstream
	if s["cache_kib"] != "" {
		roundTripper = newResponseCache(upstream, s)
	}
	proxies := make([]*httputil.ReverseProxy, len(targets))
	for i, target := range targets {
		proxies[i] = &httputil.ReverseProxy{
			Transport: roundTripper, BufferPool: &proxyBuffers, ErrorLog: discard,
			ModifyResponse: func(resp *http.Response) error {
				if s["rewrite_location"] == "1" && resp.Header.Get("Location") != "" {
					u, err := url.Parse(resp.Header.Get("Location"))
					if err == nil && u.User == nil && strings.EqualFold(u.Host, target.Host) && (u.Scheme == "https" || u.Scheme == "http") {
						u.Host = ""
						u.Scheme = ""
						if u.Path == "" {
							u.Path = "/"
						}
						if !strings.HasPrefix(u.Path, "//") && !strings.Contains(u.Path, "\\") && !strings.HasPrefix(u.EscapedPath(), "//") {
							resp.Header.Set("Location", u.String())
						}
					}
				}
				for key, values := range response {
					resp.Header[key] = values
				}
				if managedCORS {
					for key := range resp.Header {
						if strings.HasPrefix(http.CanonicalHeaderKey(key), "Access-Control-") {
							delete(resp.Header, key)
						}
					}
				}
				return nil
			},
			Rewrite: func(r *httputil.ProxyRequest) {
				if s["rewrite"] != "" {
					rewritePath(r.Out.URL, prefix, s["rewrite"])
				}
				if s["grpc"] == "1" {
					r.Out.Header.Set("Te", "trailers")
				}
				r.SetURL(target)
				if s["preserve"] == "1" {
					r.Out.Host = r.In.Host
				}
				r.SetXForwarded()
				ip, _, _ := net.SplitHostPort(r.In.RemoteAddr)
				r.Out.Header.Set("X-Real-IP", ip)
				if key := s["real_ip_header"]; key != "" {
					r.Out.Header.Set(key, ip)
				}
				if key := s["proto_header"]; key != "" {
					r.Out.Header.Set(key, r.Out.Header.Get("X-Forwarded-Proto"))
				}
				for k, v := range headers {
					r.Out.Header[k] = v
				}
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) { w.WriteHeader(http.StatusBadGateway) },
		}
	}
	if health == nil && len(proxies) == 1 {
		return proxies[0], resource, nil
	}
	var next atomic.Uint64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		index := next.Add(1) - 1
		if health == nil {
			proxies[index%uint64(len(proxies))].ServeHTTP(w, r)
			return
		}
		ready := health.ready.Load()
		if ready == nil || len(*ready) == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		selected := (*ready)[index%uint64(len(*ready))]
		proxies[selected].ServeHTTP(w, r)
	}), resource, nil
}

type virtualHost struct {
	handler http.Handler
	cert    *certificate
	logSite string
}
type hosts map[string]virtualHost
type webTable struct {
	fallback    string
	ech         []tls.EncryptedClientHelloKey
	strictTLS   map[string]bool
	hosts       hosts
	tls         bool
	requireIPv6 bool
	gateway     *gateway
	resources   []io.Closer
	active      atomic.Int64
	retired     atomic.Bool
	closeOnce   sync.Once
}

func (t *webTable) acquire() bool {
	if t.retired.Load() {
		return false
	}
	t.active.Add(1)
	if t.retired.Load() {
		t.release()
		return false
	}
	return true
}

func (t *webTable) release() {
	if t.active.Add(-1) == 0 && t.retired.Load() {
		t.closeResources()
	}
}

func (t *webTable) retire() {
	t.retired.Store(true)
	if t.active.Load() == 0 {
		t.closeResources()
	}
}

func (t *webTable) closeResources() {
	t.closeOnce.Do(func() {
		for _, resource := range t.resources {
			resource.Close()
		}
	})
}

func (g *gateway) retireWebTables() {
	for _, table := range g.sites {
		table.retire()
	}
}

// Match complete segments after the parent has enforced its policy.
type patternRoute struct {
	pattern *regexp.Regexp
	handler http.Handler
}
type pathRouter struct {
	base     http.Handler
	patterns []patternRoute
	children map[string]http.Handler
	longest  int
}

func (p pathRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for prefix := r.URL.Path; len(prefix) > 1; {
		if len(prefix) <= p.longest {
			if h := p.children[prefix]; h != nil {
				h.ServeHTTP(w, r)
				return
			}
		}
		i := strings.LastIndexByte(prefix, '/')
		if i <= 0 {
			break
		}
		prefix = prefix[:i]
	}
	for _, route := range p.patterns {
		if route.pattern.MatchString(r.URL.Path) {
			route.handler.ServeHTTP(w, r)
			return
		}
	}
	p.base.ServeHTTP(w, r)
}

func staticChild(prefix string, files http.Handler) http.Handler {
	stripped := http.StripPrefix(prefix, files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Relative links in the index must resolve below the mounted directory.
		if r.URL.Path == prefix {
			location := url.URL{Path: prefix + "/", RawQuery: r.URL.RawQuery}
			http.Redirect(w, r, location.String(), http.StatusMovedPermanently)
			return
		}
		stripped.ServeHTTP(w, r)
	})
}

func (t *webTable) handler(s section) (http.Handler, error) {
	h, resource, err := t.gateway.siteHandler(s)
	if resource != nil {
		t.resources = append(t.resources, resource)
	}
	return h, err
}

func (g *gateway) prepareWeb() error {
	var children map[string][]section
	for _, s := range g.config.all {
		if s.webChild() {
			if children == nil {
				children = make(map[string][]section)
			}
			children[s["mapping"]] = append(children[s["mapping"]], s)
		}
		switch s[".type"] {
		case "waf":
			if g.policies[s.id()] == nil {
				p, err := compilePolicy(s)
				if err != nil {
					return err
				}
				g.policies[s.id()] = p
			}
			g.note(s.id(), "防护已加载")
		case "cert":
			g.certs[s.id()] = &certificate{}
		}
	}
	for _, s := range g.config.all {
		if s[".type"] != "site" || s.webChild() {
			continue
		}
		cert := g.certs[s["cert"]]
		if cert != nil {
			cert.hosts = append(cert.hosts, s["host"])
		}
		host := normalizedHost(s["host"])
		expected, err := loadBasic(s)
		if err != nil {
			return err
		}
		limits := newSiteLimits(s)
		var active atomic.Int64
		for _, ep := range s.webEndpoints() {
			table := g.sites[ep]
			if table == nil {
				table = &webTable{hosts: make(hosts), tls: cert != nil, gateway: g}
				g.sites[ep] = table
			}
			if s["family"] == ipv6 {
				table.requireIPv6 = true
			}
			if s["tls_min"] == "1.3" {
				if table.strictTLS == nil {
					table.strictTLS = map[string]bool{}
				}
				table.strictTLS[host] = true
			}
			if name := s["ech_secret"]; name != "" {
				key, err := loadECH(name)
				if err != nil {
					return s.invalid(err.Error())
				}
				table.ech = append(table.ech, key)
			}
			handler, err := table.handler(s)
			if err != nil {
				return err
			}
			if len(expected) > 0 {
				handler = requireBasic(handler, expected...)
			}
			if rules := children[s.id()]; len(rules) > 0 {
				router := pathRouter{base: handler, children: make(map[string]http.Handler, len(rules))}
				for _, child := range rules {
					h, err := table.handler(child)
					if err != nil {
						return err
					}
					if child["action"] == "static" {
						h = staticChild(child["path"], h)
					}
					logins := expected
					if child["basic_secret"] != "" {
						logins, err = loadBasic(child)
						if err != nil {
							return err
						}
					}
					if len(logins) > 0 {
						h = requireBasic(h, logins...)
					}
					if g.config.paused[child.id()] {
						h = http.NotFoundHandler()
					}
					if raw, ok := strings.CutPrefix(child["path"], "~"); ok {
						router.patterns = append(router.patterns, patternRoute{regexp.MustCompile(raw), h})
						g.note(child.id(), s.id()+" · 正则路径已加载")
						continue
					}
					router.children[child["path"]] = h
					router.longest = max(router.longest, len(child["path"]))
					g.note(child.id(), s.id()+" · "+child["path"]+" · 已加载")
				}
				handler = router
			}
			handler = siteOptions(s, handler)
			if limits != nil {
				handler = limits.wrap(handler)
			}
			if s["default_site"] == "1" {
				table.fallback = host
			}
			if s["cors_origins"] != "" {
				handler = siteCORS(handler, strings.Fields(s["cors_origins"]), s["cors_methods"])
			}
			if limit := s.number("site_concurrency", 0); limit > 0 {
				handler = limitSite(handler, &active, int64(limit))
			}
			if p := g.policies[s["policy"]]; p != nil {
				handler = p.wrap(g, handler)
			}
			if s["trusted_proxies"] != "" {
				handler = trustedClient(handler, s["trusted_proxies"])
			}
			site := virtualHost{handler: handler, cert: cert}
			if s["access_log"] == "1" {
				site.logSite = s.id()
			}
			table.hosts[host] = site
		}
		g.note(s.id(), net.JoinHostPort(host, strconv.Itoa(s.number("port", 0)))+" · 已加载")
	}
	for name, c := range g.certs {
		s := g.config.byName[name]
		if err := c.load(s); err != nil && s["mode"] == "pem" {
			return s.invalid(err.Error())
		}
		c.baseline = c.fingerprint()
		g.note(name, c.status())
	}
	return nil
}
func normalizedHost(raw string) string {
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = raw[1 : len(raw)-1]
	}
	if strings.Contains(raw, ":") {
		if ip, err := netip.ParseAddr(raw); err == nil {
			return ip.String()
		}
	}
	return strings.TrimSuffix(strings.ToLower(raw), ".")
}

type listener struct {
	table  atomic.Pointer[webTable]
	socket net.Listener
	server *http.Server
	tls    bool
}

// TLS clients omit SNI for IP literals. Only match a site configured for the
// socket's actual address, and apply the same check to the HTTP Host header.
func tlsHost(serverName string, local net.Addr) string {
	if serverName == "" && local != nil {
		return normalizedHost(local.String())
	}
	return normalizedHost(serverName)
}

func (l *listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	table := l.acquireTable()
	if table == nil {
		http.Error(w, "Web 服务正在重载", http.StatusServiceUnavailable)
		return
	}
	defer table.release()
	table.gateway.requests.Add(1)
	if serveProof(w, r) {
		return
	}
	host := normalizedHost(r.Host)
	site, ok := table.hosts[host]
	if !ok && table.fallback != "" {
		site, ok = table.hosts[table.fallback]
	}
	if site.logSite != "" {
		webAccess.serve(w, r, site.logSite, host, site.serveHTTP)
		return
	}
	if !ok {
		w.WriteHeader(http.StatusMisdirectedRequest)
		return
	}
	site.serveHTTP(w, r)
}

func (site virtualHost) serveHTTP(w http.ResponseWriter, r *http.Request) {
	local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if r.TLS != nil && tlsHost(r.TLS.ServerName, local) != normalizedHost(r.Host) {
		w.WriteHeader(http.StatusMisdirectedRequest)
		return
	}
	if r.Method == http.MethodConnect || r.Method == http.MethodTrace || r.URL.IsAbs() {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	site.handler.ServeHTTP(w, r)
}

func (l *listener) acquireTable() *webTable {
	for {
		table := l.table.Load()
		if table == nil {
			return nil
		}
		if table.acquire() {
			return table
		}
	}
}

func (l *listener) getCert(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	table := l.acquireTable()
	if table == nil {
		return nil, errors.New("Web 服务正在重载")
	}
	defer table.release()
	name := tlsHost(hello.ServerName, hello.Conn.LocalAddr())
	site, ok := table.hosts[name]
	if !ok && table.fallback != "" {
		site = table.hosts[table.fallback]
	}
	if c := site.cert; c != nil {
		if cert := c.pair.Load(); cert != nil {
			return cert, nil
		}
		if cert := c.partial; cert != nil && cert.Leaf.VerifyHostname(name) == nil {
			return cert, nil
		}
	}
	return nil, errors.New("该域名尚未加载证书")
}
func (l *listener) serve() {
	var err error
	if l.tls {
		err = l.server.ServeTLS(l.socket, "", "")
	} else {
		err = l.server.Serve(l.socket)
	}
	if !errors.Is(err, http.ErrServerClosed) {
		log.Printf("Web 监听异常: %v", err)
	}
}
func (l *listener) close() {
	defer func() {
		if table := l.table.Swap(nil); table != nil {
			table.retire()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if l.server.Shutdown(ctx) != nil {
		l.server.Close()
	}
}

// Bind every new port before publishing changes. Failure leaves the active listeners intact.
func swapWeb(live map[webEndpoint]*listener, g *gateway) error {
	pending := map[webEndpoint]*listener{}
	for ep, t := range g.sites {
		if old := live[ep]; old != nil && old.tls != t.tls {
			return fmt.Errorf("%s 端口 %d 切换 HTTP/HTTPS 需先停用原监听", ep.family, ep.port)
		}
	}
	for ep, t := range g.sites {
		if live[ep] != nil {
			continue
		}
		network := "tcp4"
		if ep.family == ipv6 {
			network = "tcp6"
		}
		sock, err := net.Listen(network, ":"+strconv.Itoa(ep.port))
		if err != nil {
			if ep.family == ipv6 && !t.requireIPv6 && errors.Is(err, syscall.EAFNOSUPPORT) {
				t.retire()
				delete(g.sites, ep)
				continue
			}
			for _, p := range pending {
				p.socket.Close()
			}
			return fmt.Errorf("Web %s 端口 %d 绑定失败: %w", ep.family, ep.port, err)
		}
		l := &listener{socket: netutil.LimitListener(sock, 128), tls: t.tls}
		l.table.Store(t)
		l.server = &http.Server{Handler: l, ReadHeaderTimeout: 6 * time.Second, ReadTimeout: 90 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 32 << 10, ErrorLog: discard, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: l.getCert, GetEncryptedClientHelloKeys: l.echKeys, GetConfigForClient: l.tlsForHost}}
		pending[ep] = l
	}
	for ep, l := range live {
		if t := g.sites[ep]; t != nil {
			if previous := l.table.Swap(t); previous != nil {
				previous.retire()
			}
		} else {
			old := l.table.Load()
			if old != nil {
				empty := &webTable{hosts: make(hosts), gateway: old.gateway, tls: old.tls}
				if previous := l.table.Swap(empty); previous != nil {
					previous.retire()
				}
			}
			delete(live, ep)
			go l.close()
		}
	}
	for ep, l := range pending {
		live[ep] = l
		go l.serve()
	}
	return nil
}

func loadECH(name string) (tls.EncryptedClientHelloKey, error) {
	raw, err := readSecret(name)
	if err != nil {
		return tls.EncryptedClientHelloKey{}, err
	}
	return parseECH(raw)
}

func parseECH(raw string) (tls.EncryptedClientHelloKey, error) {
	var key tls.EncryptedClientHelloKey
	var err error
	fields := strings.Fields(raw)
	invalid := errors.New("ECH 凭据需为两行 Base64 的 ECHConfig 和私钥")
	if len(fields) != 2 {
		return key, invalid
	}
	key.Config, err = base64.StdEncoding.DecodeString(fields[0])
	if err != nil || len(key.Config) < 8 || binary.BigEndian.Uint16(key.Config) != 0xfe0d || int(binary.BigEndian.Uint16(key.Config[2:])) != len(key.Config)-4 {
		return key, invalid
	}
	key.PrivateKey, err = base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(key.PrivateKey) == 0 {
		return key, invalid
	}
	key.SendAsRetry = true
	return key, nil
}
func (l *listener) echKeys(_ *tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
	table := l.acquireTable()
	if table == nil {
		return nil, errors.New("站点重载中")
	}
	defer table.release()
	return table.ech, nil
}
func (l *listener) tlsForHost(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	table := l.acquireTable()
	if table == nil {
		return nil, errors.New("站点重载中")
	}
	defer table.release()
	name := tlsHost(hello.ServerName, hello.Conn.LocalAddr())
	if _, ok := table.hosts[name]; !ok {
		name = table.fallback
	}
	if !table.strictTLS[name] {
		return nil, nil
	}
	cfg := l.server.TLSConfig.Clone()
	cfg.MinVersion = tls.VersionTLS13
	return cfg, nil
}
