package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Keep the original dnspod UCI key for existing TC3 credentials.
const tencentV3 = "tencentcloudV3"

func inZone(host, zone string) bool {
	return hostname(zone) && (host == zone || strings.HasSuffix(host, "."+zone))
}

type nativeDNS struct {
	client                          *http.Client
	provider, domain, line, id, key string
	ttl                             int
	pending                         *spaceReplacement
}

func newNative(s section) (nativeDNS, error) {
	var api nativeDNS
	client, err := s.outboundClient()
	if err != nil {
		return api, err
	}
	login, err := readSecret(s["secret"])
	if err != nil {
		return api, err
	}
	return nativeCredentials(s, client, login)
}

func nativeCredentials(s section, client *http.Client, login string) (nativeDNS, error) {
	api := nativeDNS{client: client, provider: s["provider"], domain: s["domain"], line: s["line"], ttl: s.number("ttl", 600)}
	if login == "" || strings.ContainsAny(login, "\t\r\n") {
		return api, errors.New("DNS 凭据须为非空单行")
	}
	if dnsAdapters[api.provider].token {
		api.key = login
		return api, nil
	}
	id, key, ok := strings.Cut(login, ":")
	if !ok || id == "" || key == "" || strings.ContainsAny(login, " \r\n") {
		return api, errors.New("DNS 凭据请填密钥 ID:密钥")
	}
	api.id, api.key = id, key
	return api, nil
}

// AliDNS RPC signs the percent-encoded, sorted query before adding Signature.
func rpcEscape(value string) string { return strings.ReplaceAll(url.QueryEscape(value), "+", "%20") }
func (a nativeDNS) ali(ctx context.Context, action string, args url.Values, out any) error {
	endpoint, version := "https://alidns.aliyuncs.com/", "2015-01-09"
	if a.provider == "aliesa" {
		endpoint, version = "https://esa.cn-hangzhou.aliyuncs.com/", "2024-09-10"
	}
	for k, v := range map[string]string{"Action": action, "Version": version, "Format": "JSON", "AccessKeyId": a.id, "Timestamp": time.Now().UTC().Format(time.RFC3339), "SignatureMethod": "HMAC-SHA1", "SignatureVersion": "1.0", "SignatureNonce": rand.Text()} {
		args.Set(k, v)
	}
	query := strings.ReplaceAll(args.Encode(), "+", "%20")
	mac := hmac.New(sha1.New, []byte(a.key+"&"))
	mac.Write([]byte("POST&%2F&" + rpcEscape(query)))
	body := query + "&Signature=" + rpcEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	data, err := fetchWith(a.client, req, 256<<10)
	if err != nil {
		return err
	}
	var status struct{ Code string }
	if json.Unmarshal(data, &status) != nil || status.Code != "" || json.Unmarshal(data, out) != nil {
		return errors.New("阿里云操作失败 · " + action)
	}
	return nil
}
func mac256(key []byte, value string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return mac.Sum(nil)
}
func digestHex(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func (a nativeDNS) tencent(ctx context.Context, action string, args map[string]any, out any) error {
	service, version := "dnspod", "2021-03-23"
	if a.provider == "edgeone" {
		service, version = "teo", "2022-09-01"
	}
	host := service + ".tencentcloudapi.com"
	const content = "application/json; charset=utf-8"
	payload, err := json.Marshal(args)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	date := now.Format(time.DateOnly)
	stamp := strconv.FormatInt(now.Unix(), 10)
	scope := date + "/" + service + "/tc3_request"
	canonical := "POST\n/\n\ncontent-type:" + content + "\nhost:" + host + "\n\ncontent-type;host\n" + digestHex(payload)
	input := "TC3-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + digestHex([]byte(canonical))
	key := mac256(mac256(mac256([]byte("TC3"+a.key), date), service), "tc3_request")
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+host+"/", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", content)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", version)
	req.Header.Set("X-TC-Timestamp", stamp)
	req.Header.Set("Authorization", "TC3-HMAC-SHA256 Credential="+a.id+"/"+scope+", SignedHeaders=content-type;host, Signature="+hex.EncodeToString(mac256(key, input)))
	data, err := fetchWith(a.client, req, 256<<10)
	if err != nil {
		return err
	}
	var reply struct{ Response json.RawMessage }
	var status struct{ Error *struct{ Code string } }
	if json.Unmarshal(data, &reply) != nil || json.Unmarshal(reply.Response, &status) != nil {
		return errors.New("腾讯云应答异常")
	}
	if status.Error != nil {
		if action == "DescribeRecordList" && status.Error.Code == "ResourceNotFound.NoDataOfRecord" {
			return nil
		}
		return errors.New("腾讯云操作失败 · " + action)
	}
	return decodeDNS(reply.Response, out)
}
func (a nativeDNS) write(ctx context.Context, host, kind, value string, challenge bool) (string, error) {
	if a.provider != "alidns" && a.provider != "dnspod" && a.provider != tencentV3 {
		return "", errors.New("DNS 服务商无效")
	}
	if !inZone(host, a.domain) {
		return "", errors.New("记录不属于指定主域名")
	}
	label := strings.TrimSuffix(host, "."+a.domain)
	if host == a.domain {
		label = "@"
	}
	conflict := errors.New("同名、同类型、同线路记录不唯一")
	missing := errors.New("服务商未返回记录编号")
	if a.provider == "alidns" {
		line := a.line
		if line == "" {
			line = "default"
		}
		params := url.Values{"RR": {label}, "Type": {kind}, "Line": {line}, "Value": {value}, "TTL": {strconv.Itoa(a.ttl)}}
		action := "AddDomainRecord"
		if !challenge {
			var list struct {
				TotalCount    int
				DomainRecords struct {
					Record []struct {
						RecordId, Line, RR, Type, Value string
						TTL                             int
					}
				}
			}
			if err := a.ali(ctx, "DescribeSubDomainRecords", url.Values{"SubDomain": {host}, "DomainName": {a.domain}, "Type": {kind}, "PageSize": {"100"}}, &list); err != nil {
				return "", err
			}
			if list.TotalCount > len(list.DomainRecords.Record) {
				return "", conflict
			}
			for _, row := range list.DomainRecords.Record {
				if row.RR != label || row.Type != kind || row.Line != line {
					continue
				}
				if action == "UpdateDomainRecord" || row.RecordId == "" {
					return "", conflict
				}
				if kind == "TXT" && !compatibleTXT(row.Value, value) {
					return "", conflict
				}
				params.Set("RecordId", row.RecordId)
				action = "UpdateDomainRecord"
			}
		}
		if action == "AddDomainRecord" {
			params.Set("DomainName", a.domain)
		}
		var result struct{ RecordId string }
		if err := a.ali(ctx, action, params, &result); err != nil {
			return "", err
		}
		if result.RecordId == "" {
			return "", missing
		}
		return result.RecordId, nil
	}
	line := a.line
	if line == "" {
		line = "默认"
	}
	params := map[string]any{"Domain": a.domain, "SubDomain": label, "RecordType": kind, "RecordLine": line, "Value": value, "TTL": a.ttl}
	action := "CreateRecord"
	if !challenge {
		var list struct {
			RecordCountInfo struct{ ListCount int }
			RecordList      []struct {
				RecordId                uint64
				Name, Line, Type, Value string
			}
		}
		if err := a.tencent(ctx, "DescribeRecordList", map[string]any{"Domain": a.domain, "Subdomain": label, "RecordType": kind, "RecordLine": line, "Limit": 100}, &list); err != nil {
			return "", err
		}
		if list.RecordCountInfo.ListCount > len(list.RecordList) {
			return "", conflict
		}
		for _, row := range list.RecordList {
			if row.Name != label || row.Type != kind || row.Line != line {
				continue
			}
			if action == "ModifyRecord" || row.RecordId == 0 {
				return "", conflict
			}
			if kind == "TXT" && !compatibleTXT(row.Value, value) {
				return "", conflict
			}
			action = "ModifyRecord"
			params["RecordId"] = row.RecordId
		}
	}
	var result struct{ RecordId uint64 }
	if err := a.tencent(ctx, action, params, &result); err != nil {
		return "", err
	}
	if result.RecordId == 0 {
		return "", missing
	}
	return strconv.FormatUint(result.RecordId, 10), nil
}
func (a nativeDNS) remove(ctx context.Context, id string) error {
	if a.provider == "alidns" {
		return a.ali(ctx, "DeleteDomainRecord", url.Values{"RecordId": {id}}, &struct{}{})
	}
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil {
		return err
	}
	return a.tencent(ctx, "DeleteRecord", map[string]any{"Domain": a.domain, "RecordId": n}, &struct{}{})
}
func (g *gateway) publishNative(ctx context.Context, s section, kind, value string) error {
	if s["provider"] == "duckdns" {
		token, err := readSecret(s["secret"])
		if err != nil {
			return err
		}
		args := url.Values{"domains": {strings.TrimSuffix(s["host"], ".duckdns.org")}, "token": {token}}
		if kind == "AAAA" {
			args.Set("ipv6", value)
		} else {
			args.Set("ip", value)
		}
		client, err := s.outboundClient()
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, "GET", "https://www.duckdns.org/update?"+args.Encode(), nil)
		if err != nil {
			return errors.New("DuckDNS 请求错误")
		}
		data, err := fetchWith(client, req, 1024)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(data)) != "OK" {
			return errors.New("DuckDNS 更新失败")
		}
		return nil
	}
	a, err := newNative(s)
	if err != nil {
		return err
	}
	if a.provider == "spaceship" {
		if g.spacePending == nil {
			g.spacePending = make(map[string]*spaceReplacement)
		}
		a.pending = g.spacePending[s.id()]
		if a.pending == nil {
			a.pending = &spaceReplacement{}
			g.spacePending[s.id()] = a.pending
		}
	}
	if adapter, ok := dnsAdapters[a.provider]; ok {
		return a.publish(ctx, adapter, s["host"], kind, value)
	}
	_, err = a.write(ctx, s["host"], kind, value, false)
	return err
}

// These APIs either have per-host tokens or expose a record-set endpoint.
func publishTokenDNS(ctx context.Context, s section, kind, value string) error {
	token, err := readSecret(s["secret"])
	if err != nil {
		return err
	}
	client, err := s.outboundClient()
	if err != nil {
		return err
	}
	method, endpoint := "GET", ""
	var body []byte
	params := url.Values{}
	credentials := ""
	switch s["provider"] {
	case "freemyip":
		endpoint = "https://freemyip.com/update"
		params = url.Values{"domain": {s["host"]}, "token": {token}, "myip": {value}}
	case "dynv6":
		endpoint = "https://dynv6.com/api/update"
		key := "ipv4"
		if kind == "AAAA" {
			key = "ipv6"
		}
		params = url.Values{"hostname": {s["host"]}, "token": {token}, key: {value}}
	case "desec", "godaddy":
		domain := s["domain"]
		label := strings.TrimSuffix(s["host"], "."+domain)
		if s["host"] == domain {
			label = "@"
		}
		method = "PUT"
		if s["provider"] == "desec" {
			endpoint = "https://desec.io/api/v1/domains/" + domain + "/rrsets/" + label + "/" + kind + "/"
			credentials = "Token " + token
			body, _ = json.Marshal(map[string]any{"ttl": s.number("ttl", 3600), "records": []string{value}})
		} else {
			endpoint = "https://api.godaddy.com/v1/domains/" + domain + "/records/" + kind + "/" + label
			credentials = "sso-key " + token
			body, _ = json.Marshal([]map[string]any{{"ttl": s.number("ttl", 600), "data": value}})
		}
	default:
		return errors.New("未知 DNS API")
	}
	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("更新请求无效")
	}
	if credentials != "" {
		req.Header.Set("Authorization", credentials)
		req.Header.Set("Content-Type", "application/json")
		// The provider replaces the whole RRset. Require an existing singleton.
		check, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
		if err != nil {
			return errors.New("查询请求无效")
		}
		check.Header = req.Header.Clone()
		raw, err := fetchWith(client, check, 64<<10)
		if err != nil {
			return err
		}
		var old []string
		if s["provider"] == "desec" {
			var result struct{ Records []string }
			err = json.Unmarshal(raw, &result)
			old = result.Records
		} else {
			var result []struct{ Data string }
			err = json.Unmarshal(raw, &result)
			for _, item := range result {
				old = append(old, item.Data)
			}
		}
		if err != nil || len(old) != 1 {
			return errors.New("需要已有单值记录集")
		}
		if old[0] == value && s["ttl"] == "" {
			return nil
		}
	}
	data, err := fetchWith(client, req, 64<<10)
	if err != nil {
		return err
	}
	answer := strings.ToLower(strings.TrimSpace(string(data)))
	if s["provider"] == "freemyip" && answer != "ok" || s["provider"] == "dynv6" && answer != "addresses updated" && answer != "addresses unchanged" {
		return errors.New("服务商未确认更新")
	}
	return nil
}

func updateByScript(ctx context.Context, s section, kind, value string) error {
	run, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd, err := scriptCommand(run, "/etc/qingdu/providers", s["provider_script"])
	if err != nil {
		return err
	}
	data, _ := json.Marshal(map[string]any{"host": s["host"], "type": kind, "value": value, "ttl": s["ttl"], "line": s["line"], "domain": s["domain"], "secret_file": s["secret"]})
	cmd.Stdin = bytes.NewReader(data)
	if err := cmd.Run(); err != nil {
		return errors.New("DNS 服务商脚本执行失败")
	}
	return nil
}

func compatibleTXT(old, value string) bool {
	if old == value {
		return true
	}
	proto, addr, ok := strings.Cut(old, "://")
	endpoint, err := netip.ParseAddrPort(addr)
	return ok && (proto == "tcp" || proto == "udp") && strings.HasPrefix(value, proto+"://") && err == nil && endpoint.Port() != 0
}
