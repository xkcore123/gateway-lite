package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

func validProxyPath(raw string) bool {
	return len(raw) <= 2048 && strings.HasPrefix(raw, "/") && path.Clean(raw) == raw && !strings.ContainsAny(raw, "?#%\\ \t\r\n")
}

func proxyHeaders(s section) (http.Header, error) {
	if s["headers"] == "" {
		return nil, nil
	}
	headers := make(http.Header)
	if len(s["headers"]) > 8192 || strings.Contains(s["headers"], "\r") || webhookHeaders(headers, s["headers"]) != nil {
		return nil, s.invalid("反代请求头须每行填写一个 名称: 值，最多 8192 字节，禁止指定 Host 和传输控制头")
	}
	for name := range headers {
		switch name {
		case "Te", "Keep-Alive", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip":
			return nil, s.invalid("请移除连接控制头和来源头")
		}
	}
	return headers, nil
}

func responseHeaders(s section) (http.Header, error) {
	raw := s["response_headers"]
	if raw == "" {
		return nil, nil
	}
	h := make(http.Header)
	if len(raw) > 8192 || strings.Contains(raw, "\r") || webhookHeaders(h, raw) != nil {
		return nil, s.invalid("上游响应头每行一个，最多 8192 字节，禁止指定传输控制头")
	}
	for name := range h {
		switch name {
		case "Te", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Content-Encoding", "Content-Range":
			return nil, s.invalid("请移除连接控制头、内容编码和范围头")
		}
	}
	return h, nil
}

// A parent site's authentication covers the whole path tree. Never pass
// the gateway login to a downstream application as its own credentials.
func basicLogins(raw string) ([][sha256.Size]byte, error) {
	var logins [][sha256.Size]byte
	users := make(map[string]bool)
	for line := range strings.SplitSeq(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		user, pass, ok := strings.Cut(line, ":")
		if !ok || user == "" || pass == "" || users[user] || strings.Contains(line, "\r") || len(logins) >= 32 {
			return nil, errors.New("Basic 凭据每行填写 用户名:密码，最多 32 个不同用户名")
		}
		users[user] = true
		logins = append(logins, sha256.Sum256([]byte(line)))
	}
	return logins, nil
}

func requireBasic(next http.Handler, expected ...[sha256.Size]byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		actual := sha256.Sum256([]byte(user + ":" + pass))
		matched := 0
		for i := range expected {
			matched |= subtle.ConstantTimeCompare(actual[:], expected[i][:])
		}
		if !ok || matched != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="Qingdu", charset="UTF-8"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		r.Header.Del("Authorization")
		next.ServeHTTP(w, r)
	})
}

func limitSite(next http.Handler, active *atomic.Int64, limit int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := active.Add(1)
		defer active.Add(-1)
		if count > limit {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Only OPTIONS preflight can finish before Basic authentication. A real
// request always goes through the parent site's authentication and router.
func siteCORS(next http.Handler, origins []string, custom ...string) http.Handler {
	methods := "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
	if len(custom) > 0 && custom[0] != "" {
		methods = strings.Join(strings.Fields(strings.ReplaceAll(custom[0], ",", " ")), ", ")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		head := w.Header()
		head.Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		preflight := r.Method == http.MethodOptions && origin != "" && r.Header.Get("Access-Control-Request-Method") != ""
		if len(r.Header.Values("Origin")) == 1 && slices.Contains(origins, origin) {
			head.Set("Access-Control-Allow-Origin", origin)
			head.Set("Access-Control-Allow-Credentials", "true")
			if preflight {
				head.Set("Access-Control-Allow-Methods", methods)
				head.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Range, X-Requested-With")
				head.Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		} else if preflight {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type siteTransport struct{ *http.Transport }

func (t siteTransport) Close() error {
	t.CloseIdleConnections()
	return nil
}

// Only the outbound URL changes. Preserve escaped slashes and other encodings
// in the unmatched suffix even if the matched prefix itself was escaped.
func rewritePath(u *url.URL, prefix, replacement string) {
	if !strings.HasPrefix(u.Path, prefix) {
		return
	}
	suffix := u.Path[len(prefix):]
	base := strings.TrimSuffix(replacement, "/")
	if u.RawPath != "" {
		raw := u.EscapedPath()
		for i := 0; i < len(prefix); i++ {
			if raw[0] == '%' {
				raw = raw[3:]
			} else {
				raw = raw[1:]
			}
		}
		// The request target must still start with a literal slash.
		if base == "" && strings.HasPrefix(raw, "%") && strings.HasPrefix(suffix, "/") {
			raw = "/" + raw[3:]
		}
		u.RawPath = (&url.URL{Path: base}).EscapedPath() + raw
	}
	u.Path = base + suffix
	if u.Path == "" {
		u.Path = "/"
	}
}

// Both listeners of a dual-stack site share one checker. Publish a complete
// round at once so requests never wait for probes or see a partial result.
type upstreamHealth struct {
	transport *http.Transport
	targets   []*url.URL
	path      string
	host      string
	headers   http.Header
	ready     atomic.Pointer[[]int]
}

func (h *upstreamHealth) probe(ctx context.Context, target *url.URL) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	u := url.URL{Scheme: target.Scheme, Host: target.Host, Path: h.path}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false
	}
	if h.host != "" {
		req.Host = h.host
		if addr, err := netip.ParseAddr(h.host); err == nil && addr.Is6() {
			req.Host = "[" + h.host + "]"
		}
	}
	for k, v := range h.headers {
		req.Header[k] = v
	}
	roundTripper := h.transport
	if roundTripper == nil {
		roundTripper = transport
	}
	resp, err := roundTripper.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (h *upstreamHealth) check(ctx context.Context) {
	ready := make([]int, 0, len(h.targets))
	for i, target := range h.targets {
		if h.probe(ctx, target) {
			ready = append(ready, i)
		}
		if ctx.Err() != nil {
			return
		}
	}
	h.ready.Store(&ready)
}

func (h *upstreamHealth) run(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		h.check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
