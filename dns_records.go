package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"qingdu/internal/wanprobe"
	"slices"
	"strconv"
	"strings"
)

// Compare destinations independently of address sources. Cloudflare has
// its own ID checks. Arbitrary scripts and callbacks can have other targets.
type dnsTarget struct {
	provider, domain, host, kind, line, secret, user, endpoint string
}

func (c *settings) dnsTarget(s section) (dnsTarget, bool) {
	provider := s["provider"]
	if provider == tencentV3 {
		provider = "dnspod"
	}
	t := dnsTarget{provider: provider, host: s["host"], kind: c.recordType(s), secret: s["secret"]}
	switch provider {
	case "cloudflare", "script", "callback":
		return dnsTarget{}, false
	case "dyndns", "noip", "dynu", "pubyun":
		t.user = s["user"]
		if provider == "dyndns" {
			t.endpoint = s["endpoint"]
		}
	case "duckdns", "freemyip", "dynv6", "dnshe_token":
		// Token-only providers have no zone selector.
	default:
		t.domain = s["domain"]
		line := dnsAdapters[provider].defaultLine
		switch provider {
		case "alidns":
			line = "default"
		case "dnspod":
			line = "默认"
		}
		if line != "" {
			t.line = s.get("line", line)
			if provider == "jdcloud" {
				t.line = strconv.Itoa(s.number("line", -1))
			}
		}
	}
	return t, true
}

func (s section) hasDNSAPI() bool {
	switch s["provider"] {
	case "cloudflare", "alidns", "dnspod", tencentV3, "script":
		return true
	}
	adapter, ok := dnsAdapters[s["provider"]]
	return ok && !adapter.addressOnly
}

func (s section) validateDNSOptions() error {
	if err := s.validateOutbound(); err != nil {
		return err
	}
	if s["multi"] == "1" {
		_, match, _ := strings.Cut(s["lookup"], " | ")
		if s["provider"] != "cloudflare" || s["source"] != "interface4" && s["source"] != "interface6" || s["record_id"] != "" || s["compare_dns"] == "1" || strings.HasPrefix(match, "@") || match != "" && strings.Trim(match, "0123456789") == "" {
			return errors.New("多值同步需要 Cloudflare 网卡来源，可用正则筛选，请清空记录 ID 并关闭单值回查")
		}
	}
	if s["source"] == "static" {
		if !s.hasDNSAPI() || s["compare_dns"] == "1" || s["proxied"] != "" || strings.TrimSpace(s["content"]) == "" || len(s["content"]) > 2048 || strings.ContainsAny(s["content"], "\r\n") {
			return errors.New("固定记录需要 DNS API 和单行内容，请关闭回查并留空代理状态")
		}
		switch s["record_type"] {
		case "TXT", "CNAME", "NS":
		case "MX", "CAA", "SRV", "HTTPS", "SVCB":
			if s["provider"] == "cloudflare" {
				if _, err := s.recordPayload(); err != nil {
					return err
				}
			}
		default:
			return errors.New("固定记录类型无效")
		}
		if s["provider"] == "cloudflare" && !zoneID.MatchString(s["record_id"]) {
			return errors.New("固定记录请绑定已有记录 ID")
		}
	}
	if s["provider"] == "script" && (!identifier.MatchString(s["provider_script"]) || s["secret"] != "" && !identifier.MatchString(s["secret"])) {
		return errors.New("请检查服务商脚本及凭据文件名")
	}
	if s["provider"] == "duckdns" && !strings.HasSuffix(s["host"], ".duckdns.org") {
		return errors.New("请使用 duckdns.org 子域名")
	}
	if adapter, ok := dnsAdapters[s["provider"]]; ok {
		return adapter.validate(s)
	}
	switch s["provider"] {
	case "alidns", "dnspod", tencentV3, "desec", "godaddy":
		if !inZone(s["host"], s["domain"]) || s.checkRange("ttl", 1, 86400) != nil {
			return errors.New("请检查主域名和 TTL")
		}
	}
	return nil
}

func publicSet(data interfaceStatus, v6 bool, filter addressFilter) (netip.AddrPort, string, error) {
	rows := data.V4
	if v6 {
		rows = data.localIPv6()
	}
	var ips []string
	for _, row := range rows {
		ip, err := netip.ParseAddr(row.Address)
		if err != nil || !row.current() || ip.Is6() != v6 || !wanprobe.PublicAddr(ip) {
			continue
		}
		if filter.pattern != nil && !filter.pattern.MatchString(ip.String()) {
			continue
		}
		if !slices.Contains(ips, ip.String()) {
			ips = append(ips, ip.String())
		}
		if len(ips) > 16 {
			return netip.AddrPort{}, "", errors.New("多值超过 16 个，请缩小筛选范围")
		}
	}
	if len(ips) == 0 {
		return netip.AddrPort{}, "", errors.New("无有效公网地址，保留原记录")
	}
	slices.Sort(ips)
	return netip.AddrPortFrom(netip.MustParseAddr(ips[0]), 0), strings.Join(ips, " "), nil
}

// Own only records carrying this rule's comment. Add all missing values
// before removing stale ones so a failed refresh leaves a usable answer.
func (c cf) reconcile(ctx context.Context, s section, kind string, values []string) error {
	if len(values) == 0 {
		return errors.New("拒绝清空记录集")
	}
	var rows []record
	path := "?type=" + kind + "&name=" + url.QueryEscape(s["host"]) + "&per_page=100"
	if err := c.call(ctx, "GET", path, nil, &rows); err != nil {
		return err
	}
	if len(rows) >= 100 {
		return errors.New("记录集过大，已暂停同步")
	}
	owner := "qingdu:" + s.id()
	keep := map[string]bool{}
	var stale []string
	for _, row := range rows {
		if row.Type != kind || !strings.EqualFold(row.Name, s["host"]) || !zoneID.MatchString(row.ID) {
			return errors.New("记录集应答不匹配")
		}
		ip, err := netip.ParseAddr(row.Content)
		if err != nil {
			return errors.New("记录内容异常")
		}
		value := ip.String()
		if row.Comment != owner {
			keep[value] = true
			continue
		}
		if !slices.Contains(values, value) || keep[value] {
			stale = append(stale, row.ID)
			continue
		}
		keep[value] = true
		patch := map[string]any{}
		if c.ttl > 0 && c.ttl != row.TTL {
			patch["ttl"] = c.ttl
		}
		if c.proxied != "" && row.Proxied != (c.proxied == "1") {
			patch["proxied"] = c.proxied == "1"
			if c.proxied == "1" {
				patch["ttl"] = 1
			}
		}
		if len(patch) > 0 {
			if err := c.call(ctx, "PATCH", "/"+row.ID, patch, nil); err != nil {
				return err
			}
		}
	}
	for _, v := range values {
		if keep[v] {
			continue
		}
		payload := map[string]any{"name": s["host"], "type": kind, "content": v, "ttl": max(1, c.ttl), "comment": owner, "proxied": c.proxied == "1"}
		if err := c.call(ctx, "POST", "", payload, nil); err != nil {
			return err
		}
	}
	for _, id := range stale {
		if err := c.call(ctx, "DELETE", "/"+id, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

func (s section) recordPayload() (map[string]any, error) {
	value := s["content"]
	payload := map[string]any{}
	switch s["record_type"] {
	case "SRV", "CAA", "HTTPS", "SVCB":
		var data map[string]any
		if json.Unmarshal([]byte(value), &data) != nil || len(data) == 0 {
			return nil, errors.New("记录内容需要 Cloudflare data JSON 对象")
		}
		payload["data"] = data
	case "MX":
		pref, host, _ := strings.Cut(value, " ")
		n, err := strconv.ParseUint(pref, 10, 16)
		if err != nil || !hostname(host) {
			return nil, errors.New("MX 内容请填优先级和域名")
		}
		payload["priority"] = n
		payload["content"] = host
	case "TXT":
		payload["content"] = strconv.Quote(value)
	default:
		payload["content"] = value
	}
	if s["ttl"] != "" {
		payload["ttl"] = s.number("ttl", 1)
	}
	return payload, nil
}
func (c cf) staticRecord(ctx context.Context, s section) error {
	var row record
	if err := c.call(ctx, "GET", "/"+c.recordID, nil, &row); err != nil {
		return err
	}
	if row.ID != c.recordID || !strings.EqualFold(row.Name, s["host"]) || row.Type != s["record_type"] {
		return errors.New("记录 ID、域名或类型不匹配")
	}
	payload, err := s.recordPayload()
	if err != nil {
		return err
	}
	return c.call(ctx, "PATCH", "/"+c.recordID, payload, nil)
}

func validRecordName(s section) bool {
	name := s["host"]
	if s["source"] == "static" || s["source"] == "stun_txt" {
		labels := strings.Split(name, ".")
		for i, part := range labels {
			if len(part) > 63 {
				return false
			}
			labels[i] = strings.TrimPrefix(part, "_")
		}
		return len(name) <= 253 && hostname(strings.Join(labels, "."))
	}
	return hostname(name)
}
