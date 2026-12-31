//go:build coraza

package main

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"

	"github.com/corazawaf/coraza-coreruleset/lts/v4"
	"github.com/corazawaf/coraza/v3"
)

const edition = "Coraza 版"

// A single immutable CRS ruleset serves all policies. Per-request state is isolated.
var crsInspector = sync.OnceValues(func() (inspector, error) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(lts.FS).WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 524288
SecRequestBodyInMemoryLimit 524288
SecRequestBodyNoFilesLimit 524288
SecRequestBodyLimitAction Reject
SecResponseBodyAccess Off
SecAuditEngine Off
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/(?:[a-z0-9_.-]+[+])?json" "id:200001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
Include @crs-setup-lts.conf.example
Include @owasp_crs_lts/REQUEST-*.conf
`))
	if err != nil {
		return nil, fmt.Errorf("CRS 初始化失败: %w", err)
	}
	return func(r *http.Request, body []byte) string {
		tx := waf.NewTransaction()
		defer tx.Close()
		remote, rp, _ := net.SplitHostPort(r.RemoteAddr)
		clientPort, _ := strconv.Atoi(rp)
		var local, lp string
		if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			local, lp, _ = net.SplitHostPort(a.String())
		}
		port, _ := strconv.Atoi(lp)
		tx.ProcessConnection(remote, clientPort, local, port)
		tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
		tx.SetServerName(r.Host)
		tx.AddRequestHeader("Host", r.Host)
		for key, values := range r.Header {
			for _, v := range values {
				tx.AddRequestHeader(key, v)
			}
		}
		for _, te := range r.TransferEncoding {
			tx.AddRequestHeader("Transfer-Encoding", te)
		}
		if stop := tx.ProcessRequestHeaders(); stop != nil {
			return fmt.Sprintf("CRS %d", stop.RuleID)
		}
		if len(body) > 0 {
			stop, n, err := tx.WriteRequestBody(body)
			if stop != nil {
				return fmt.Sprintf("CRS %d", stop.RuleID)
			}
			if err != nil || n != len(body) {
				return "CRS 请求体读取异常"
			}
		}
		stop, err := tx.ProcessRequestBody()
		if err != nil {
			return "CRS 检查异常"
		}
		if stop != nil {
			return fmt.Sprintf("CRS %d", stop.RuleID)
		}
		return ""
	}, nil
})
