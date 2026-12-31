package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

func (d dnsChange) dynadot() error {
	form := url.Values{"domain": {d.domain}, "subDomain": {d.label}, "containRoot": {strconv.FormatBool(d.host == d.domain)}, "type": {d.kind}, "ip": {d.value}, "pwd": {d.key}, "ttl": {strconv.Itoa(d.ttl)}}
	var res struct {
		Status string
		Code   *int `json:"error_code"`
	}
	if err := d.call("POST", "https://www.dynadot.com/set_ddns", form, &res); err != nil {
		return err
	}
	if res.Code == nil || *res.Code < 0 || !strings.EqualFold(res.Status, "success") {
		return errDNSWrite
	}
	return nil
}

func (d dnsChange) dnsHE() error {
	// The DDNS token is issued for exactly one record, including its family.
	const endpoint = "https://api005.dnshe.com/index.php?m=domain_hub&endpoint=ddns&action=update"
	req, err := d.request("POST", endpoint, map[string]string{"ip": d.value})
	if err != nil {
		return err
	}
	raw, err := fetchWith(d.client, req, 4096)
	if err != nil {
		return err
	}
	var result struct {
		Success    bool
		Status, IP string
	}
	status := string(bytes.TrimSpace(raw))
	if json.Unmarshal(raw, &result) == nil {
		if !result.Success {
			return errDNSWrite
		}
		status = result.Status
		if result.IP != "" {
			ip, err := netip.ParseAddr(result.IP)
			if err != nil || ip.String() != d.value {
				return errDNSWrite
			}
		}
	}
	if !strings.EqualFold(status, "good") && !strings.EqualFold(status, "nochg") {
		return errDNSWrite
	}
	return nil
}

func (d dnsChange) nameCom() error {
	endpoint := "https://api.name.com/core/v1/domains/" + d.domain + "/records"
	var list struct {
		TotalCount, LastPage, NextPage int
		Records                        []struct {
			ID                 dnsID
			Host, Type, Answer string
			TTL                int
		}
	}
	if err := d.call("GET", endpoint+"?perPage=1000", nil, &list); err != nil {
		return err
	}
	if list.Records == nil || list.NextPage > 0 || list.LastPage > 1 || list.TotalCount > len(list.Records) {
		return errDNSList
	}
	var match dnsMatch
	for _, row := range list.Records {
		if row.Type == d.kind && (strings.EqualFold(row.Host, d.shortName()) || row.Host == d.label) {
			match.include(d, string(row.ID), row.Answer, row.TTL)
		}
	}
	if match.err != nil || match.skip {
		return match.err
	}
	method := "POST"
	if match.id != "" {
		method = "PUT"
		endpoint += "/" + match.id
	}
	payload := map[string]any{"host": d.shortName(), "type": d.kind, "answer": d.value, "ttl": d.ttl}
	var result struct{ ID dnsID }
	if err := d.call(method, endpoint, payload, &result); err != nil {
		return err
	}
	if result.ID == "" || match.id != "" && string(result.ID) != match.id {
		return errDNSWrite
	}
	return nil
}

func (d dnsChange) nameSilo() error {
	const base = "https://www.namesilo.com/api/"
	params := url.Values{"version": {"1"}, "type": {"json"}, "key": {d.key}, "domain": {d.domain}}
	var list struct {
		Reply struct {
			Code json.Number
			Rows []struct {
				ID                dnsID `json:"record_id"`
				Host, Type, Value string
				TTL               json.Number
			} `json:"resource_record"`
		}
	}
	if err := d.call("GET", base+"dnsListRecords?"+params.Encode(), nil, &list); err != nil {
		return err
	}
	if list.Reply.Code != "300" || list.Reply.Rows == nil {
		return errDNSList
	}
	var match dnsMatch
	for _, row := range list.Reply.Rows {
		if row.Type == d.kind && strings.EqualFold(strings.TrimSuffix(row.Host, "."), d.host) {
			ttl, _ := strconv.Atoi(row.TTL.String())
			match.include(d, string(row.ID), row.Value, ttl)
		}
	}
	if match.err != nil || match.skip {
		return match.err
	}
	action := "dnsAddRecord"
	if match.id != "" {
		action = "dnsUpdateRecord"
		params.Set("rrid", match.id)
	}
	params.Set("rrhost", d.shortName())
	params.Set("rrtype", d.kind)
	params.Set("rrvalue", d.value)
	params.Set("rrttl", strconv.Itoa(d.ttl))
	var res struct{ Reply struct{ Code json.Number } }
	if err := d.call("GET", base+action+"?"+params.Encode(), nil, &res); err != nil {
		return err
	}
	if res.Reply.Code != "300" {
		return errDNSWrite
	}
	return nil
}

func (d dnsChange) porkbun() error {
	const base = "https://api.porkbun.com/api/json/v3/dns/"
	data := map[string]string{"apikey": d.id, "secretapikey": d.key}
	var list struct {
		Status  string
		Records []struct {
			ID                  dnsID
			Name, Type, Content string
			TTL                 json.Number
		}
	}
	if err := d.call("POST", base+"retrieve/"+d.domain, data, &list); err != nil {
		return err
	}
	if list.Status != "SUCCESS" || list.Records == nil {
		return errDNSList
	}
	var match dnsMatch
	for _, row := range list.Records {
		if row.Type == d.kind && strings.EqualFold(row.Name, d.host) {
			ttl, _ := strconv.Atoi(row.TTL.String())
			match.include(d, string(row.ID), row.Content, ttl)
		}
	}
	if match.err != nil || match.skip {
		return match.err
	}
	path := "create/" + d.domain
	if match.id != "" {
		path = "edit/" + d.domain + "/" + match.id
	}
	data["name"] = d.shortName()
	data["type"] = d.kind
	data["content"] = d.value
	data["ttl"] = strconv.Itoa(d.ttl)
	var res struct{ Status string }
	if err := d.call("POST", base+path, data, &res); err != nil {
		return err
	}
	if res.Status != "SUCCESS" {
		return errDNSWrite
	}
	return nil
}

func (d dnsChange) vercel() error {
	const base = "https://api.vercel.com/"
	endpoint := "domains/" + d.domain + "/records"
	var list struct {
		Records []struct {
			ID, Name, Type, Value string
			TTL                   int
		}
		Pagination struct{ Next *int64 }
	}
	if err := d.call("GET", base+"v5/"+endpoint+"?limit=100", nil, &list); err != nil {
		return err
	}
	if list.Records == nil || list.Pagination.Next != nil || len(list.Records) >= 100 {
		return errDNSList
	}
	var match dnsMatch
	for _, row := range list.Records {
		if row.Type == d.kind && (strings.EqualFold(row.Name, d.shortName()) || row.Name == d.label) {
			match.include(d, row.ID, row.Value, row.TTL)
		}
	}
	if match.err != nil || match.skip {
		return match.err
	}
	data := map[string]any{"type": d.kind, "value": d.value, "ttl": d.ttl}
	method, path := "POST", "v2/"+endpoint
	if match.id == "" {
		data["name"] = d.shortName()
	} else {
		method, path = "PATCH", "v1/domains/records/"+match.id
	}
	var res struct {
		UID, ID string
	}
	if err := d.call(method, base+path, data, &res); err != nil {
		return err
	}
	if res.ID == "" && res.UID == "" {
		return errDNSWrite
	}
	return nil
}

// Only a confirmed save authorizes cleanup on the next scheduled attempt.
// A process restart discards that proof, so ambiguous sets fail closed.
type spaceReplacement struct {
	old, saved string
}

type spaceshipRecord struct {
	Name, Type, Address, Value string
	TTL                        int
	Group                      struct{ Type string }
}

func (d dnsChange) spaceship() error {
	endpoint := "https://spaceship.dev/api/v1/dns/records/" + d.domain
	var list struct {
		Items []spaceshipRecord
		Total int
	}
	if err := d.call("GET", endpoint+"?take=500&skip=0", nil, &list); err != nil {
		return err
	}
	if list.Items == nil || list.Total > len(list.Items) {
		return errDNSList
	}
	var match dnsMatch
	field := "address"
	if d.kind == "TXT" {
		field = "value"
	}
	var values []string
	for _, row := range list.Items {
		if !strings.EqualFold(row.Name, d.label) || row.Type != d.kind {
			continue
		}
		if row.Group.Type != "" && !strings.EqualFold(row.Group.Type, "custom") {
			return errDNSConflict
		}
		old := row.Address
		if d.kind == "TXT" {
			old = row.Value
		}
		values = append(values, old)
		match.include(d, "custom", old, row.TTL)
	}
	if d.pending == nil {
		d.pending = &spaceReplacement{}
	}
	deleteValue := func(old string) error {
		item := map[string]string{"name": d.label, "type": d.kind, field: old}
		if err := d.call("DELETE", endpoint, []any{item}, nil); err != nil {
			return err
		}
		*d.pending = spaceReplacement{}
		return nil
	}
	if pending := *d.pending; pending.saved != "" && len(values) == 2 &&
		(values[0] == pending.old && values[1] == pending.saved || values[1] == pending.old && values[0] == pending.saved) {
		if d.value == pending.old {
			return deleteValue(pending.saved)
		}
		if err := deleteValue(pending.old); err != nil || d.value == pending.saved {
			return err
		}
		match = dnsMatch{old: pending.saved}
	}
	*d.pending = spaceReplacement{}
	if match.err != nil || match.skip {
		return match.err
	}
	item := map[string]any{"name": d.label, "type": d.kind, field: d.value, "ttl": d.ttl}
	// Spaceship adds a value. Only remove the exact old value after a successful
	// save. Never force changes to conflicting, provider-managed records.
	if err := d.call("PUT", endpoint, map[string]any{"force": false, "items": []any{item}}, nil); err != nil {
		return err
	}
	if match.old == "" || match.old == d.value {
		return nil
	}
	*d.pending = spaceReplacement{old: match.old, saved: d.value}
	return deleteValue(match.old)
}
