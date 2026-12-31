package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (d dnsChange) signCloud(req *http.Request, body []byte) {
	now := time.Now().UTC()
	path := req.URL.EscapedPath()
	query := strings.ReplaceAll(req.URL.RawQuery, "+", "%20")
	req.URL.RawQuery = query
	if d.provider == "baiducloud" {
		prefix := "bce-auth-v1/" + d.id + "/" + now.Format(time.RFC3339) + "/1800"
		canonical := strings.Join([]string{req.Method, path, query, "host:" + req.URL.Host}, "\n")
		signingKey := hex.EncodeToString(mac256([]byte(d.key), prefix))
		req.Header.Set("Authorization", prefix+"/host/"+hex.EncodeToString(mac256([]byte(signingKey), canonical)))
		return
	}
	stamp := now.Format("20060102T150405Z")
	digest := digestHex(body)
	headers := []string{"content-type", "host"}
	algorithm, service, ending := "HMAC-SHA256", "DNS", "request"
	secret := []byte(d.key)
	switch d.provider {
	case "huaweicloud":
		algorithm = "SDK-HMAC-SHA256"
		path = strings.TrimSuffix(path, "/") + "/"
		headers = append(headers, "x-sdk-date")
		req.Header.Set("X-Sdk-Date", stamp)
	case "jdcloud":
		algorithm, service, ending = "JDCLOUD2-HMAC-SHA256", "domainservice", "jdcloud2_request"
		secret = []byte("JDCLOUD2" + d.key)
		headers = append(headers, "x-jdcloud-date", "x-jdcloud-nonce")
		req.Header.Set("X-Jdcloud-Date", stamp)
		var nonce [16]byte
		rand.Read(nonce[:])
		nonce[6] = nonce[6]&0x0f | 0x40
		nonce[8] = nonce[8]&0x3f | 0x80
		req.Header.Set("X-Jdcloud-Nonce", fmt.Sprintf("%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:]))
	case "volcengine":
		headers = append(headers, "x-content-sha256", "x-date")
		req.Header.Set("X-Content-Sha256", digest)
		req.Header.Set("X-Date", stamp)
	}
	var fields strings.Builder
	for _, name := range headers {
		val := req.Header.Get(name)
		if name == "host" {
			val = req.URL.Host
		}
		fields.WriteString(name + ":" + val + "\n")
	}
	signed := strings.Join(headers, ";")
	canonical := strings.Join([]string{req.Method, path, query, fields.String(), signed, digest}, "\n")
	credential := "Access=" + d.id
	input := algorithm + "\n" + stamp + "\n"
	if d.provider != "huaweicloud" {
		parts := []string{stamp[:8], "cn-north-1", service, ending}
		for _, part := range parts {
			secret = mac256(secret, part)
		}
		scope := strings.Join(parts, "/")
		credential = "Credential=" + d.id + "/" + scope
		input += scope + "\n"
	}
	signature := hex.EncodeToString(mac256(secret, input+digestHex([]byte(canonical))))
	req.Header.Set("Authorization", algorithm+" "+credential+", SignedHeaders="+signed+", Signature="+signature)
}

func (d dnsChange) baidu() error {
	endpoint := "https://dns.baidubce.com/v1/dns/zone/" + d.domain + "/record"
	var list struct {
		IsTruncated bool
		NextMarker  string
		Records     []struct {
			ID                                 dnsID
			RR, Type, Line, Value, Description string
			TTL                                int
		}
	}
	if err := d.call("GET", endpoint+"?rr="+rpcEscape(d.label), nil, &list); err != nil {
		return err
	}
	if list.Records == nil || list.IsTruncated || list.NextMarker != "" {
		return errDNSList
	}
	var match dnsMatch
	payload := map[string]any{"rr": d.label, "type": d.kind, "value": d.value, "ttl": d.ttl}
	for _, row := range list.Records {
		if strings.EqualFold(row.RR, d.label) && row.Type == d.kind && row.Line == d.line {
			match.include(d, string(row.ID), row.Value, row.TTL)
			payload["description"] = row.Description
		}
	}
	if match.err != nil || match.skip {
		return match.err
	}
	method := "POST"
	if match.id == "" {
		payload["line"] = d.line
	} else {
		method = "PUT"
		endpoint += "/" + match.id
	}
	return d.call(method, endpoint+"?clientToken="+rand.Text(), payload, nil)
}

func (d dnsChange) huawei() error {
	const base = "https://dns.myhuaweicloud.com"
	var zones struct {
		Zones    []struct{ ID, Name string }
		Metadata struct {
			TotalCount int `json:"total_count"`
		}
	}
	if err := d.call("GET", base+"/v2/zones?name="+d.domain+"&type=public", nil, &zones); err != nil {
		return err
	}
	zone := ""
	for _, row := range zones.Zones {
		if strings.EqualFold(row.Name, d.domain+".") {
			if zone != "" {
				return errDNSZone
			}
			zone = row.ID
		}
	}
	if !dnsPathID.MatchString(zone) || zones.Metadata.TotalCount > len(zones.Zones) {
		return errDNSZone
	}
	endpoint := base + "/v2.1/zones/" + zone + "/recordsets"
	params := url.Values{"name": {d.host}, "type": {d.kind}, "limit": {"100"}}
	var list struct {
		Recordsets []struct {
			ID, Name, Type, Line string
			Records              []string
			TTL                  int
		}
		Metadata struct {
			TotalCount int `json:"total_count"`
		}
		Links struct{ Next string }
	}
	if err := d.call("GET", endpoint+"?"+params.Encode(), nil, &list); err != nil {
		return err
	}
	if list.Recordsets == nil || list.Metadata.TotalCount > len(list.Recordsets) || list.Links.Next != "" {
		return errDNSList
	}
	var match dnsMatch
	for _, row := range list.Recordsets {
		if !strings.EqualFold(row.Name, d.host+".") || row.Type != d.kind || row.Line != d.line {
			continue
		}
		if len(row.Records) != 1 {
			return errDNSConflict
		}
		old := row.Records[0]
		if d.kind == "TXT" {
			var err error
			old, err = strconv.Unquote(old)
			if err != nil {
				return errDNSConflict
			}
		}
		match.include(d, row.ID, old, row.TTL)
	}
	if match.err != nil || match.skip {
		return match.err
	}
	value := d.value
	if d.kind == "TXT" {
		value = strconv.Quote(value)
	}
	payload := map[string]any{"name": d.host + ".", "type": d.kind, "records": []string{value}, "ttl": d.ttl}
	method := "POST"
	if match.id == "" {
		payload["line"] = d.line
	} else {
		method = "PUT"
		endpoint += "/" + match.id
	}
	var res struct{ ID, Status string }
	if err := d.call(method, endpoint, payload, &res); err != nil {
		return err
	}
	if res.ID == "" || res.Status == "ERROR" || match.id != "" && res.ID != match.id {
		return errDNSWrite
	}
	return nil
}

type jdList[T any] struct {
	Result struct {
		DataList              []T
		TotalCount, TotalPage int
	}
}

func (list jdList[T]) complete() bool {
	return list.Result.DataList != nil && list.Result.TotalCount <= len(list.Result.DataList) && list.Result.TotalPage <= 1
}
func (d dnsChange) jd() error {
	const base = "https://domainservice.jdcloud-api.com/v2/regions/cn-north-1/domain"
	var zones jdList[struct {
		ID         int
		DomainName string
	}]
	if err := d.call("GET", base+"?domainName="+d.domain+"&pageNumber=1&pageSize=100", nil, &zones); err != nil {
		return err
	}
	if !zones.complete() {
		return errDNSList
	}
	zone := 0
	for _, row := range zones.Result.DataList {
		if strings.EqualFold(row.DomainName, d.domain) {
			if zone != 0 {
				return errDNSZone
			}
			zone = row.ID
		}
	}
	if zone <= 0 {
		return errDNSZone
	}
	endpoint := base + "/" + strconv.Itoa(zone) + "/ResourceRecord"
	var list jdList[struct {
		ID, TTL, Weight             int
		HostRecord, HostValue, Type string
		ViewValue                   []int
	}]
	if err := d.call("GET", endpoint+"?pageNumber=1&pageSize=100&search="+rpcEscape(d.label), nil, &list); err != nil {
		return err
	}
	if !list.complete() {
		return errDNSList
	}
	line, err := strconv.Atoi(d.line)
	if err != nil {
		return errDNSReply
	}
	data := map[string]any{"hostRecord": d.label, "hostValue": d.value, "ttl": d.ttl, "type": d.kind, "viewValue": line}
	var match dnsMatch
	for _, row := range list.Result.DataList {
		if !strings.EqualFold(row.HostRecord, d.label) || row.Type != d.kind {
			continue
		}
		if len(row.ViewValue) == 0 {
			return errDNSReply
		}
		if row.ViewValue[len(row.ViewValue)-1] != line {
			continue
		}
		match.include(d, strconv.Itoa(row.ID), row.HostValue, row.TTL)
		data["weight"] = row.Weight
	}
	if match.err != nil || match.skip {
		return match.err
	}
	method := "POST"
	if match.id != "" {
		method = "PUT"
		endpoint += "/" + match.id
		data["domainName"] = d.domain
	}
	var res struct {
		RequestID string
	}
	if err := d.call(method, endpoint, map[string]any{"req": data}, &res); err != nil {
		return err
	}
	if res.RequestID == "" {
		return errDNSWrite
	}
	return nil
}

func (d dnsChange) volcCall(action string, params url.Values, payload any, out any) error {
	method := "GET"
	if payload != nil {
		method = "POST"
	}
	params.Set("Action", action)
	params.Set("Version", "2018-08-01")
	var reply struct {
		ResponseMetadata struct {
			RequestID string
			Error     json.RawMessage
		}
		Result json.RawMessage
	}
	if err := d.call(method, "https://open.volcengineapi.com/?"+params.Encode(), payload, &reply); err != nil {
		return err
	}
	if reply.ResponseMetadata.RequestID == "" || len(reply.ResponseMetadata.Error) != 0 && string(reply.ResponseMetadata.Error) != "null" {
		return errDNSReply
	}
	return decodeDNS(reply.Result, out)
}
func (d dnsChange) volc() error {
	var zones struct {
		Zones []struct {
			ZID      int
			ZoneName string
		}
		Total int
	}
	if err := d.volcCall("ListZones", url.Values{"Key": {d.domain}}, nil, &zones); err != nil {
		return err
	}
	zone := 0
	for _, row := range zones.Zones {
		if strings.EqualFold(row.ZoneName, d.domain) {
			if zone != 0 {
				return errDNSZone
			}
			zone = row.ZID
		}
	}
	if zone <= 0 || zones.Total > len(zones.Zones) {
		return errDNSZone
	}
	params := url.Values{"ZID": {strconv.Itoa(zone)}, "Type": {d.kind}, "Host": {d.label}, "SearchMode": {"exact"}, "PageSize": {"100"}, "PageNumber": {"1"}}
	var list struct {
		Records []struct {
			RecordID, Type, Host, Value, Line string
			TTL                               int
		}
		TotalCount int
	}
	if err := d.volcCall("ListRecords", params, nil, &list); err != nil {
		return err
	}
	if list.Records == nil || list.TotalCount > len(list.Records) {
		return errDNSList
	}
	var match dnsMatch
	for _, row := range list.Records {
		if strings.EqualFold(row.Host, d.label) && row.Type == d.kind && row.Line == d.line {
			match.include(d, row.RecordID, row.Value, row.TTL)
		}
	}
	if match.err != nil || match.skip {
		return match.err
	}
	data := map[string]any{"Type": d.kind, "Host": d.label, "Value": d.value, "Line": d.line, "TTL": d.ttl}
	action := "CreateRecord"
	if match.id != "" {
		data["RecordID"] = match.id
		action = "UpdateRecord"
	} else {
		data["ZID"] = zone
	}
	var res struct {
		RecordID string
		Status   bool
	}
	if err := d.volcCall(action, url.Values{}, data, &res); err != nil {
		return err
	}
	if !res.Status && res.RecordID == "" {
		return errDNSWrite
	}
	return nil
}
