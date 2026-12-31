package main

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (d dnsChange) dnsHERecords() error {
	const base = "https://api005.dnshe.com/index.php?m=domain_hub&endpoint="
	var domains struct {
		Success    bool
		Subdomains []struct {
			ID         int64
			FullDomain string `json:"full_domain"`
		}
		Pagination struct {
			More bool `json:"has_more"`
		}
	}
	query := "subdomains&action=list&fields=id,full_domain&per_page=100&search=" + d.domain
	if err := d.call("GET", base+query, nil, &domains); err != nil {
		return err
	}
	if !domains.Success || domains.Pagination.More {
		return errDNSList
	}
	var zone int64
	for _, row := range domains.Subdomains {
		if strings.EqualFold(row.FullDomain, d.domain) {
			if zone != 0 {
				return errDNSZone
			}
			zone = row.ID
		}
	}
	if zone <= 0 {
		return errDNSZone
	}
	const endpoint = base + "dns_records&action="
	var list struct {
		Success bool
		Count   int
		Records []struct {
			ID                        int64
			Type, Name, Content, Line string
			TTL                       int
		}
	}
	if err := d.call("GET", endpoint+"list&subdomain_id="+strconv.FormatInt(zone, 10), nil, &list); err != nil {
		return err
	}
	if !list.Success || list.Records == nil || list.Count > len(list.Records) {
		return errDNSList
	}
	var match dnsMatch
	var id int64
	for _, row := range list.Records {
		if row.Line == "" {
			row.Line = "default"
		}
		if strings.EqualFold(row.Name, d.host) && row.Type == d.kind && row.Line == d.line {
			id = row.ID
			match.include(d, strconv.FormatInt(id, 10), row.Content, row.TTL)
		}
	}
	if match.err != nil || match.skip {
		return match.err
	}
	data := map[string]any{"content": d.value, "ttl": d.ttl}
	action := "create"
	if id > 0 {
		action = "modify"
		data["id"] = id
	} else {
		data["subdomain_id"] = zone
		data["type"] = d.kind
		data["name"] = d.label
		if d.line != "default" {
			data["line"] = d.line
		}
	}
	var result struct{ Success bool }
	if err := d.call("POST", endpoint+action, data, &result); err != nil {
		return err
	}
	if !result.Success {
		return errDNSWrite
	}
	return nil
}

func (d dnsChange) legacyPod() error {
	endpoint := "https://dnsapi.cn/Record."
	if d.provider == "dnspodcom" {
		endpoint = "https://api.dnspod.com/Record."
	}
	args := url.Values{"login_token": {d.id + "," + d.key}, "format": {"json"}, "domain": {d.domain}, "sub_domain": {d.label}, "record_type": {d.kind}, "record_line": {d.line}, "length": {"100"}}
	type status struct{ Code json.Number }
	var list struct {
		Status status
		Info   struct {
			Count json.Number `json:"record_total"`
			Rows  json.Number `json:"records_num"`
		}
		Records []struct {
			ID                      dnsID
			Name, Type, Line, Value string
			TTL                     json.Number
		}
	}
	if err := d.call("POST", endpoint+"List", args, &list); err != nil {
		return err
	}
	// Code 10 is Record.List's explicit empty response. Other errors must
	// never turn into Create, even when the HTTP response was successful.
	switch list.Status.Code {
	case "1":
		total, _ := list.Info.Count.Int64()
		rows, _ := list.Info.Rows.Int64()
		if list.Records == nil || max(total, rows) > int64(len(list.Records)) || len(list.Records) >= 100 {
			return errDNSList
		}
	case "10":
		if len(list.Records) != 0 {
			return errDNSList
		}
	default:
		return errDNSReply
	}
	var match dnsMatch
	for _, row := range list.Records {
		if strings.EqualFold(row.Name, d.label) && row.Type == d.kind && row.Line == d.line {
			ttl, _ := strconv.Atoi(row.TTL.String())
			match.include(d, string(row.ID), row.Value, ttl)
		}
	}
	if match.err != nil || match.skip {
		return match.err
	}
	args.Del("length")
	args.Set("value", d.value)
	args.Set("ttl", strconv.Itoa(d.ttl))
	action := "Create"
	if match.id != "" {
		args.Set("record_id", match.id)
		action = "Modify"
	}
	var result struct{ Status status }
	if err := d.call("POST", endpoint+action, args, &result); err != nil {
		return err
	}
	if result.Status.Code != "1" {
		return errDNSWrite
	}
	return nil
}

func (d dnsChange) dnsLA() error {
	const base = "https://api.dns.la/api/"
	number := map[string]int{"A": 1, "AAAA": 28, "TXT": 16}[d.kind]
	query := url.Values{"domain": {d.domain}, "host": {d.label}, "type": {strconv.Itoa(number)}, "pageIndex": {"1"}, "pageSize": {"100"}}
	var list struct {
		Code int
		Data struct {
			Total   int
			Results []struct {
				ID, LineID dnsID
				Host, Data string
				Type, TTL  int
			}
		}
	}
	if err := d.call("GET", base+"recordList?"+query.Encode(), nil, &list); err != nil {
		return err
	}
	if list.Code != 200 || list.Data.Results == nil || list.Data.Total > len(list.Data.Results) {
		return errDNSList
	}
	var match dnsMatch
	for _, row := range list.Data.Results {
		if strings.EqualFold(row.Host, d.label) && row.Type == number && (string(row.LineID) == d.line || row.LineID == "" && d.line == "0") {
			match.include(d, string(row.ID), row.Data, row.TTL)
		}
	}
	if match.err != nil || match.skip {
		return match.err
	}
	body := map[string]any{"host": d.label, "type": number, "data": d.value, "ttl": d.ttl}
	if d.line != "0" {
		body["lineId"] = d.line
	}
	method := "POST"
	if match.id == "" {
		body["domain"] = d.domain
	} else {
		body["id"] = match.id
		method = "PUT"
	}
	var res struct{ Code int }
	if err := d.call(method, base+"record", body, &res); err != nil {
		return err
	}
	if res.Code != 200 {
		return errDNSWrite
	}
	return nil
}

func (d dnsChange) westRequest(action string, params url.Values, out any) error {
	stamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
	// West.cn v2 requires this specific token format.
	digest := md5.Sum([]byte(d.id + d.key + stamp))
	params.Set("act", action)
	params.Set("domain", d.domain)
	params.Set("username", d.id)
	params.Set("time", stamp)
	params.Set("token", hex.EncodeToString(digest[:]))
	return d.call("POST", "https://api.west.cn/api/v2/domain/", params, out)
}

func (d dnsChange) west() error {
	var list struct {
		Result json.Number
		Data   struct {
			Total json.Number
			Items []struct {
				ID                dnsID
				Item, Type, Value string
				Line              dnsID
				TTL               json.Number
			}
		}
	}
	query := url.Values{"host": {d.label}, "type": {d.kind}, "limit": {"100"}, "pageno": {"1"}}
	if err := d.westRequest("getdnsrecord", query, &list); err != nil {
		return err
	}
	total, _ := list.Data.Total.Int64()
	if list.Result != "200" || list.Data.Items == nil || total > int64(len(list.Data.Items)) {
		return errDNSList
	}
	var match dnsMatch
	for _, row := range list.Data.Items {
		if strings.EqualFold(row.Item, d.label) && row.Type == d.kind && (string(row.Line) == d.line || row.Line == "" && d.line == "0") {
			ttl, _ := strconv.Atoi(row.TTL.String())
			match.include(d, string(row.ID), row.Value, ttl)
		}
	}
	if match.err != nil || match.skip {
		return match.err
	}
	form := url.Values{"value": {d.value}, "type": {d.kind}, "ttl": {strconv.Itoa(d.ttl)}, "line": {d.line}, "level": {"1"}}
	action := "adddnsrecord"
	if match.id == "" {
		form.Set("host", d.label)
	} else {
		form.Set("id", match.id)
		action = "moddnsrecord"
	}
	var res struct{ Result json.Number }
	if err := d.westRequest(action, form, &res); err != nil {
		return err
	}
	if res.Result != "200" {
		return errDNSWrite
	}
	return nil
}
