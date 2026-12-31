package main

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// ESA keeps both families in a single comma-separated A/AAAA record. Replace
// one family at a time, preserving all values in the other family.
func (d dnsChange) esaAddresses(old string) (string, error) {
	parts := strings.Split(old, ",")
	found := false
	for i, raw := range parts {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || ip.Is4In6() || ip.Zone() != "" {
			return "", errDNSConflict
		}
		if ip.Is4() != (d.kind == "A") {
			continue
		}
		if found {
			return "", errDNSConflict
		}
		parts[i] = d.value
		found = true
	}
	if !found {
		parts = append(parts, d.value)
	}
	return strings.Join(parts, ","), nil
}

func (d dnsChange) esa() error {
	var sites struct {
		TotalCount int
		Sites      []struct {
			SiteID               dnsID
			SiteName, AccessType string
		}
	}
	if err := d.ali(d.ctx, "ListSites", url.Values{"SiteName": {d.domain}}, &sites); err != nil {
		return err
	}
	siteID, access := "", ""
	for _, site := range sites.Sites {
		if strings.EqualFold(site.SiteName, d.domain) {
			if siteID != "" {
				return errDNSZone
			}
			siteID, access = string(site.SiteID), site.AccessType
		}
	}
	if siteID == "" || sites.TotalCount > len(sites.Sites) {
		return errDNSZone
	}
	kind := d.kind
	if kind != "TXT" {
		kind = "A/AAAA"
	}
	var list struct {
		TotalCount int
		Records    []struct {
			RecordID               dnsID
			RecordName, RecordType string
			TTL                    int
			Data                   struct{ Value string }
		}
	}
	args := url.Values{"SiteId": {siteID}, "RecordName": {d.host}, "Type": {kind}, "PageSize": {"100"}}
	if err := d.ali(d.ctx, "ListRecords", args, &list); err != nil {
		return err
	}
	if list.Records == nil || list.TotalCount > len(list.Records) {
		return errDNSList
	}
	params := url.Values{"Type": {kind}, "Ttl": {strconv.Itoa(d.ttl)}}
	recordID, value := "", d.value
	same := false
	for _, row := range list.Records {
		if !strings.EqualFold(row.RecordName, d.host) || row.RecordType != "" && row.RecordType != kind {
			continue
		}
		if recordID != "" || row.RecordID == "" {
			return errDNSConflict
		}
		recordID = string(row.RecordID)
		if kind == "TXT" {
			if !compatibleTXT(row.Data.Value, d.value) {
				return errDNSConflict
			}
		} else {
			var err error
			value, err = d.esaAddresses(row.Data.Value)
			if err != nil {
				return err
			}
		}
		same = value == row.Data.Value && d.ttl == row.TTL
	}
	if same {
		return nil
	}
	data, _ := json.Marshal(map[string]string{"Value": value})
	params.Set("Data", string(data))
	action := "CreateRecord"
	if recordID == "" {
		params.Set("SiteId", siteID)
		params.Set("RecordName", d.host)
		if access == "CNAME" && kind == "A/AAAA" {
			params.Set("Proxied", "true")
			params.Set("BizName", "web")
		}
	} else {
		action = "UpdateRecord"
		params.Set("RecordId", recordID)
	}
	var result struct {
		RequestID string
		RecordID  dnsID
	}
	if err := d.ali(d.ctx, action, params, &result); err != nil {
		return err
	}
	if result.RequestID == "" || recordID == "" && result.RecordID == "" {
		return errDNSWrite
	}
	return nil
}

func (d dnsChange) edgeOne() error {
	type filter struct {
		Name   string
		Values []string
	}
	var zones struct {
		TotalCount int
		Zones      []struct{ ZoneID, ZoneName string }
	}
	params := map[string]any{"Filters": []filter{{"zone-name", []string{d.domain}}}}
	if err := d.tencent(d.ctx, "DescribeZones", params, &zones); err != nil {
		return err
	}
	zone := ""
	for _, row := range zones.Zones {
		if strings.EqualFold(row.ZoneName, d.domain) {
			if zone != "" {
				return errDNSZone
			}
			zone = row.ZoneID
		}
	}
	if zone == "" || zones.TotalCount > len(zones.Zones) {
		return errDNSZone
	}
	var list struct {
		TotalCount int
		DnsRecords []struct {
			RecordId, Name, Type, Location, Content, Status string
			Weight, TTL                                     int
		}
	}
	params = map[string]any{"ZoneId": zone, "Limit": 100, "Filters": []filter{{"name", []string{d.host}}, {"type", []string{d.kind}}}}
	if err := d.tencent(d.ctx, "DescribeDnsRecords", params, &list); err != nil {
		return err
	}
	if list.DnsRecords == nil || list.TotalCount > len(list.DnsRecords) {
		return errDNSList
	}
	var match dnsMatch
	record := map[string]any{"Name": d.host, "Type": d.kind, "Content": d.value, "TTL": d.ttl, "Location": d.line}
	for _, row := range list.DnsRecords {
		if !strings.EqualFold(row.Name, d.host) || row.Type != d.kind || row.Location != d.line {
			continue
		}
		match.include(d, row.RecordId, row.Content, row.TTL)
		if row.Weight > 0 {
			record["Weight"] = row.Weight
		}
		if row.Status != "" {
			record["Status"] = row.Status
		}
	}
	if match.err != nil || match.skip {
		return match.err
	}
	action := "CreateDnsRecord"
	if match.id == "" {
		record["ZoneId"] = zone
	} else {
		action = "ModifyDnsRecords"
		record["RecordId"] = match.id
		record = map[string]any{"ZoneId": zone, "DnsRecords": []any{record}}
	}
	var result struct{ RequestID string }
	if err := d.tencent(d.ctx, action, record, &result); err != nil {
		return err
	}
	if result.RequestID == "" {
		return errDNSWrite
	}
	return nil
}
