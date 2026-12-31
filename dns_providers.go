package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Each entry owns its request format. The gateway still owns scheduling, retries,
// address validation, credential files and status notifications.
type dnsAdapter struct {
	update      func(dnsChange) error
	token       bool
	addressOnly bool
	defaultLine string
}

var dnsAdapters = map[string]dnsAdapter{
	"aliesa":      {update: dnsChange.esa},
	"baiducloud":  {update: dnsChange.baidu, defaultLine: "default"},
	"edgeone":     {update: dnsChange.edgeOne, defaultLine: "Default"},
	"dnsla":       {update: dnsChange.dnsLA, defaultLine: "0"},
	"dnspodcn":    {update: dnsChange.legacyPod, defaultLine: "默认"},
	"dnspodcom":   {update: dnsChange.legacyPod, defaultLine: "default"},
	"dynadot":     {update: dnsChange.dynadot, token: true, addressOnly: true},
	"huaweicloud": {update: dnsChange.huawei, defaultLine: "default_view"},
	"jdcloud":     {update: dnsChange.jd, defaultLine: "-1"},
	"namecom":     {update: dnsChange.nameCom},
	"namesilo":    {update: dnsChange.nameSilo, token: true},
	"spaceship":   {update: dnsChange.spaceship},
	"porkbun":     {update: dnsChange.porkbun},
	"vercel":      {update: dnsChange.vercel, token: true},
	"volcengine":  {update: dnsChange.volc, defaultLine: "default"},
	"west":        {update: dnsChange.west, defaultLine: "0"},
	"dnshe":       {update: dnsChange.dnsHERecords, defaultLine: "default"},
	"dnshe_token": {update: dnsChange.dnsHE, token: true, addressOnly: true},
}

func (a dnsAdapter) validate(s section) error {
	if !identifier.MatchString(s["secret"]) {
		return errors.New("请填写凭据文件名")
	}
	if s["source"] == "static" && s["record_type"] != "TXT" {
		return errors.New("该服务商的固定记录仅支持 TXT")
	}
	if s["provider"] != "dnshe_token" {
		if !inZone(s["host"], s["domain"]) {
			return errors.New("记录不属于指定主域名")
		}
		if err := s.checkRange("ttl", 1, 86400); err != nil {
			return err
		}
	} else if s["ttl"] != "" {
		return errors.New("DNSHE 由服务商管理 TTL")
	}
	line := s["line"]
	if line != "" && (a.defaultLine == "" || len(line) > 128 || strings.ContainsAny(line, "\r\n\t")) {
		return errors.New("该服务商不支持此线路设置")
	}
	if s["provider"] == "jdcloud" && line != "" {
		n, err := strconv.ParseInt(line, 10, 32)
		if err != nil || n < -1 {
			return errors.New("京东云线路请填数字 ID")
		}
	}
	if s["provider"] == "west" && (len(s["content"]) != len([]rune(s["content"])) || len(line) != len([]rune(line))) {
		return errors.New("西部数码线路与 TXT 仅支持 ASCII")
	}
	return nil
}

type dnsChange struct {
	nativeDNS
	ctx                      context.Context
	host, label, kind, value string
}

func (a nativeDNS) publish(ctx context.Context, adapter dnsAdapter, host, kind, value string) error {
	if a.provider != "dnshe_token" && !inZone(host, a.domain) {
		return errors.New("记录不属于指定主域名")
	}
	if kind != "A" && kind != "AAAA" && (kind != "TXT" || adapter.addressOnly) {
		return errors.New("服务商不支持此记录类型")
	}
	if a.line == "" {
		a.line = adapter.defaultLine
	}
	label := strings.TrimSuffix(host, "."+a.domain)
	if host == a.domain {
		label = "@"
	}
	change := dnsChange{nativeDNS: a, ctx: ctx, host: host, label: label, kind: kind, value: value}
	if err := adapter.update(change); err != nil {
		return errors.New(a.provider + " · " + err.Error())
	}
	return nil
}

func (d dnsChange) shortName() string {
	if d.label == "@" {
		return ""
	}
	return d.label
}

var (
	errDNSReply    = errors.New("服务商应答异常")
	errDNSWrite    = errors.New("服务商未确认更新")
	errDNSList     = errors.New("记录列表缺失或分页不完整，已暂停同步")
	errDNSZone     = errors.New("未找到唯一匹配的主域名")
	errDNSConflict = errors.New("记录不唯一或与已有内容冲突，已保留原记录")
	dnsPathID      = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,160}$`)
)

// Some APIs encode the same record ID as an integer on creation and a string
// on lookup. Never round through float64 or interpolate an unchecked path.
type dnsID string

func (id *dnsID) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*id = ""
		return nil
	}
	if len(data) > 0 && data[0] == '"' {
		return json.Unmarshal(data, (*string)(id))
	}
	if _, err := strconv.ParseUint(string(data), 10, 64); err != nil {
		return errDNSReply
	}
	*id = dnsID(data)
	return nil
}

type dnsMatch struct {
	id, old string
	skip    bool
	err     error
}

// Call only for the exact owner, type and line. Check the entire list even
// when the first answer already has the desired value.
func (m *dnsMatch) include(d dnsChange, id, old string, ttl int) {
	if m.id != "" || id == "0" || strings.HasPrefix(id, "-") || !dnsPathID.MatchString(id) || old == "" {
		m.err = errDNSConflict
		return
	}
	if d.kind == "TXT" {
		if !compatibleTXT(old, d.value) {
			m.err = errDNSConflict
			return
		}
	} else {
		ip, err := netip.ParseAddr(old)
		if err != nil || ip.Is4() != (d.kind == "A") {
			m.err = errDNSConflict
			return
		}
		old = ip.String()
	}
	m.id, m.old = id, old
	m.skip = old == d.value && (ttl == 0 || ttl == d.ttl)
}

// Request errors and decoder errors can contain tokens, query strings and
// provider data. Only propagate bounded, local diagnostics to status.json.
func decodeDNS(data []byte, out any) error {
	var envelope struct {
		Error   json.RawMessage
		Success *bool
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) || json.Unmarshal(data, &envelope) != nil {
		return errDNSReply
	}
	if envelope.Success != nil && !*envelope.Success || envelope.Error != nil && string(envelope.Error) != "null" {
		return errDNSReply
	}
	if json.Unmarshal(data, out) != nil {
		return errDNSReply
	}
	return nil
}

func (d dnsChange) request(method, endpoint string, body any) (*http.Request, error) {
	var raw []byte
	ct := "application/json"
	switch v := body.(type) {
	case nil:
	case url.Values:
		raw = []byte(v.Encode())
		ct = "application/x-www-form-urlencoded"
	default:
		var err error
		raw, err = json.Marshal(v)
		if err != nil {
			return nil, errors.New("DNS 请求编码失败")
		}
	}
	req, err := http.NewRequestWithContext(d.ctx, method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("DNS 请求无效")
	}
	req.Header.Set("Content-Type", ct)
	switch d.provider {
	case "namecom", "dnsla":
		req.SetBasicAuth(d.id, d.key)
	case "vercel", "dnshe_token":
		req.Header.Set("Authorization", "Bearer "+d.key)
	case "spaceship", "dnshe":
		req.Header.Set("X-API-Key", d.id)
		req.Header.Set("X-API-Secret", d.key)
	case "baiducloud", "huaweicloud", "jdcloud", "volcengine":
		d.signCloud(req, raw)
	}
	return req, nil
}

func (d dnsChange) call(method, endpoint string, body, out any) error {
	req, err := d.request(method, endpoint, body)
	if err != nil {
		return err
	}
	raw, err := fetchWith(d.client, req, 512<<10)
	if err != nil {
		return err
	}
	if out == nil {
		if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "{}" {
			return nil
		}
		return errDNSWrite
	}
	return decodeDNS(raw, out)
}
