package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// Use real field spellings and request paths, without contacting public DNS.
// Each update must select exactly one record, use the right account and ID,
// and stop on a failed read, failed write or ambiguous response.
type providerFixture struct {
	host, auth        string
	zone, list, write string
	method, operation string
}

var dnsFixtures = map[string]providerFixture{
	"aliesa":      {"esa.cn-hangzhou.aliyuncs.com", "Signature=", `{"Sites":[{"SiteId":12,"SiteName":"lab.example"}]}`, `{"Records":[{"RecordName":"svc.lab.example","RecordId":35,"RecordType":"A/AAAA","Data":{"Value":"8.8.8.8,2001:db8::2"}}]}`, `{"RequestId":"ok"}`, "POST", "Action=UpdateRecord"},
	"baiducloud":  {"dns.baidubce.com", "bce-auth-v1/fixture/", "", `{"records":[{"id":"35","rr":"svc","type":"A","line":"default","value":"8.8.8.8"}]}`, "", "PUT", "/v1/dns/zone/lab.example/record/35"},
	"edgeone":     {"teo.tencentcloudapi.com", "/teo/tc3_request", `{"Response":{"Zones":[{"ZoneId":"zone-1","ZoneName":"lab.example"}]}}`, `{"Response":{"DnsRecords":[{"RecordId":"35","Name":"svc.lab.example","Type":"A","Location":"Default","Content":"8.8.8.8"}]}}`, `{"Response":{"RequestId":"ok"}}`, "POST", "ModifyDnsRecords"},
	"dnsla":       {"api.dns.la", "Basic ", "", `{"code":200,"data":{"total":1,"results":[{"id":"35","type":1,"host":"svc","data":"8.8.8.8","lineId":null}]}}`, `{"code":200}`, "PUT", "/api/record"},
	"dnspodcn":    {"dnsapi.cn", "login_token=fixture,sample", "", `{"status":{"code":"1"},"records":[{"id":"35","type":"A","name":"svc","value":"8.8.8.8","line":"默认"}]}`, `{"status":{"code":"1"}}`, "POST", "/Record.Modify"},
	"dnspodcom":   {"api.dnspod.com", "login_token=fixture,sample", "", `{"status":{"code":"1"},"records":[{"id":35,"type":"A","name":"svc","value":"8.8.8.8","line":"default"}]}`, `{"status":{"code":"1"}}`, "POST", "/Record.Modify"},
	"dynadot":     {"www.dynadot.com", "pwd=sample", "", "", `{"status":"success","error_code":0}`, "POST", "/set_ddns"},
	"huaweicloud": {"dns.myhuaweicloud.com", "SDK-HMAC-SHA256 Access=fixture", `{"zones":[{"id":"zone","name":"lab.example."}]}`, `{"recordsets":[{"name":"svc.lab.example.","id":"35","type":"A","line":"default_view","records":["8.8.8.8"]}]}`, `{"id":"35","status":"PENDING_UPDATE"}`, "PUT", "/v2.1/zones/zone/recordsets/35"},
	"jdcloud":     {"domainservice.jdcloud-api.com", "/domainservice/jdcloud2_request", `{"result":{"dataList":[{"id":9,"domainName":"lab.example"}]}}`, `{"result":{"dataList":[{"id":35,"hostRecord":"svc","type":"A","hostValue":"8.8.8.8","viewValue":[-1]}]}}`, `{"requestId":"ok","result":{}}`, "PUT", "/v2/regions/cn-north-1/domain/9/ResourceRecord/35"},
	"namecom":     {"api.name.com", "Basic ", "", `{"records":[{"id":35,"host":"svc","type":"A","answer":"8.8.8.8"}]}`, `{"id":35}`, "PUT", "/core/v1/domains/lab.example/records/35"},
	"namesilo":    {"www.namesilo.com", "key=sample", "", `{"reply":{"code":300,"resource_record":[{"record_id":"35","host":"svc.lab.example","type":"A","value":"8.8.8.8"}]}}`, `{"reply":{"code":"300"}}`, "GET", "/api/dnsUpdateRecord"},
	"spaceship":   {"spaceship.dev", "fixture:sample", "", `{"total":1,"items":[{"name":"svc","type":"A","address":"8.8.8.8","group":{"type":"custom"}}]}`, "", "PUT", "/api/v1/dns/records/lab.example"},
	"porkbun":     {"api.porkbun.com", `"secretapikey":"sample"`, "", `{"status":"SUCCESS","records":[{"id":"35","name":"svc.lab.example","type":"A","content":"8.8.8.8"}]}`, `{"status":"SUCCESS"}`, "POST", "/dns/edit/lab.example/35"},
	"vercel":      {"api.vercel.com", "Bearer sample", "", `{"records":[{"id":"35","name":"svc","type":"A","value":"8.8.8.8"}]}`, `{"id":"35"}`, "PATCH", "/v1/domains/records/35"},
	"volcengine":  {"open.volcengineapi.com", "/cn-north-1/DNS/request", `{"ResponseMetadata":{"RequestId":"ok"},"Result":{"Zones":[{"ZID":2,"ZoneName":"lab.example"}]}}`, `{"ResponseMetadata":{"RequestId":"ok"},"Result":{"Records":[{"RecordID":"35","Type":"A","Host":"svc","Line":"default","Value":"8.8.8.8"}]}}`, `{"ResponseMetadata":{"RequestId":"ok"},"Result":{"RecordID":"35"}}`, "POST", "Action=UpdateRecord"},
	"west":        {"api.west.cn", "token=", "", `{"result":200,"data":{"total":"1","items":[{"id":35,"type":"A","item":"svc","line":"","value":"8.8.8.8"}]}}`, `{"result":200}`, "POST", "act=moddnsrecord"},
	"dnshe":       {"api005.dnshe.com", "fixture:sample", `{"success":true,"subdomains":[{"id":7,"full_domain":"lab.example"}]}`, `{"success":true,"records":[{"id":35,"name":"svc.lab.example","type":"A","content":"8.8.8.8"}]}`, `{"success":true}`, "POST", "action=modify"},
	"dnshe_token": {"api005.dnshe.com", "Bearer sample", "", "", `{"success":true,"status":"nochg","ip":"1.1.1.1"}`, "POST", "endpoint=ddns"},
}

func TestDDNSProviderRequests(t *testing.T) {
	for name, adapter := range dnsAdapters {
		t.Run(name, func(t *testing.T) {
			f, ok := dnsFixtures[name]
			if !ok {
				t.Fatal("missing provider fixture")
			}
			for _, mode := range []string{"update", "unauthorized", "rejected", "malformed"} {
				var replies []string
				if f.zone != "" {
					replies = append(replies, f.zone)
				}
				if f.list != "" {
					replies = append(replies, f.list)
				}
				writeIndex := len(replies)
				replies = append(replies, f.write)
				if name == "spaceship" && mode == "update" {
					replies = append(replies, "")
				}
				count := 0
				client := &http.Client{Transport: dnsTransport(func(r *http.Request) (*http.Response, error) {
					if r.URL.Scheme != "https" || r.URL.Host != f.host || count >= len(replies) {
						t.Fatalf("unexpected %s request %d", mode, count)
					}
					content, _ := io.ReadAll(r.Body)
					body, _ := url.QueryUnescape(string(content))
					wire := r.URL.RequestURI() + " " + body + " " + r.Header.Get("Authorization") + " " + r.Header.Get("X-TC-Action") + " " + r.Header.Get("X-API-Key") + ":" + r.Header.Get("X-API-Secret")
					if !strings.Contains(wire, f.auth) {
						t.Fatal("wrong authentication")
					}
					if count == writeIndex {
						if r.Method != f.method || !strings.Contains(wire, f.operation) || !strings.Contains(wire, "1.1.1.1") {
							t.Fatalf("wrong %s operation", mode)
						}
						if name == "aliesa" && !strings.Contains(wire, "1.1.1.1,2001:db8::2") {
							t.Fatal("lost IPv6")
						}
						if !adapter.addressOnly && name != "spaceship" && !strings.Contains(wire, "35") {
							t.Fatal("missing record ID")
						}
					}
					if count > writeIndex && (r.Method != "DELETE" || !strings.Contains(body, "8.8.8.8") || strings.Contains(body, "1.1.1.1")) {
						t.Fatal("incorrect removal")
					}
					response := replies[count]
					w := httptest.NewRecorder()
					if mode == "unauthorized" {
						w.WriteHeader(401)
						response = "sample"
					} else if mode == "rejected" && count == writeIndex {
						response = `{"success":false,"error":"sample"}`
					} else if mode == "malformed" {
						response = "null"
					}
					count++
					io.WriteString(w, response)
					return w.Result(), nil
				})}
				login := "fixture:sample"
				if adapter.token {
					login = "sample"
				}
				api, err := nativeCredentials(section{"provider": name, "domain": "lab.example"}, client, login)
				if err != nil {
					t.Fatal(err)
				}
				err = api.publish(t.Context(), adapter, "svc.lab.example", "A", "1.1.1.1")
				expected := len(replies)
				if mode == "unauthorized" || mode == "malformed" {
					expected = 1
				}
				if count != expected || (err == nil) != (mode == "update") || err != nil && strings.Contains(err.Error(), "sample") {
					t.Fatal(mode, count, err)
				}
			}
		})
	}
}

func TestProviderSettings(t *testing.T) {
	main := section{".name": "main", ".type": "global", "enabled": "1"}
	for name, adapter := range dnsAdapters {
		rule := section{".name": "dns", ".type": "ddns", "enabled": "1", "provider": name, "domain": "lab.example", "host": "svc.lab.example", "secret": "fixture", "source": "wan6"}
		cfg, err := parseSettings([]section{main, rule})
		if err != nil || cfg.recordType(rule) != "AAAA" {
			t.Fatal(name, err)
		}
		rule["source"], rule["record_type"], rule["content"] = "static", "TXT", "hello"
		if _, err := parseSettings([]section{main, rule}); (err == nil) == adapter.addressOnly {
			t.Fatal(name, err)
		}
		rule["source"] = "wan"
		rule["secret"] = "../bad"
		if _, err := parseSettings([]section{main, rule}); err == nil {
			t.Fatal(name, "invalid secret accepted")
		}
		rule["secret"] = "fixture"
		rule["domain"] = "other.example"
		if _, err := parseSettings([]section{main, rule}); err == nil && name != "dnshe_token" {
			t.Fatal(name, "zone mismatch")
		}
		if !adapter.token {
			if _, err := nativeCredentials(rule, nil, "missing-id"); err == nil {
				t.Fatal(name, "credentials")
			}
		}
	}
	rule := section{".name": "dns", ".type": "ddns", "enabled": "1", "provider": tencentV3, "domain": "lab.example", "host": "svc.lab.example", "secret": "fixture", "source": "wan"}
	if _, err := parseSettings([]section{main, rule}); err != nil {
		t.Fatal(err)
	}
	rule["provider"] = "pubyun"
	endpoint, err := dyndnsURL(rule, netip.MustParseAddr("1.1.1.1"))
	if err != nil || !strings.HasPrefix(endpoint, "https://members.pubyun.com/dyndns/update?") {
		t.Fatal(endpoint, err)
	}
}

func TestProviderCreateAndConflict(t *testing.T) {
	for _, tc := range []struct {
		list, kind, value string
		write, success    bool
	}{
		{`{"records":[]}`, "AAAA", "2001:db8::1", true, true},
		{`{"records":[]}`, "TXT", "tcp://1.1.1.1:9000", true, true},
		{`{"records":[{"id":2,"name":"svc","type":"TXT","value":"owner"}]}`, "TXT", "tcp://1.1.1.1:9000", false, false},
		{`{"records":[{"id":2,"name":"svc","type":"A","value":"1.1.1.1"},{"id":3,"name":"svc","type":"A","value":"8.8.8.8"}]}`, "A", "1.1.1.1", false, false},
		{`{"records":[{"id":"x","name":"svc","type":"A","value":"1.1.1.1","ttl":600}]}`, "A", "1.1.1.1", false, true},
		{`{"records":[],"pagination":{"next":1}}`, "A", "1.1.1.1", false, false},
		{`{"records":[{"id":"../other","name":"svc","type":"A","value":"8.8.8.8"}]}`, "A", "1.1.1.1", false, false},
		{`{"records":[],"error":{"code":"forbidden"}}`, "A", "1.1.1.1", false, false},
	} {
		writes := 0
		api := nativeDNS{domain: "lab.example", provider: "vercel", key: "sample", ttl: 600}
		api.client = &http.Client{Transport: dnsTransport(func(r *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			if r.Method == "GET" {
				io.WriteString(w, tc.list)
			} else {
				writes++
				var row struct {
					Name, Value, Type string
					TTL               int
				}
				if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&row) != nil || row.Name != "svc" || row.Value != tc.value || row.Type != tc.kind || row.TTL != 600 {
					t.Fatal("unexpected write")
				}
				io.WriteString(w, `{"uid":"created"}`)
			}
			return w.Result(), nil
		})}
		err := api.publish(t.Context(), dnsAdapters[api.provider], "svc.lab.example", tc.kind, tc.value)
		if (err == nil) != tc.success || (writes == 1) != tc.write {
			t.Fatal(tc, err, writes)
		}
	}
}

func TestSpaceshipRetry(t *testing.T) {
	api := nativeDNS{domain: "lab.example", provider: "spaceship", key: "sample", id: "fixture", ttl: 600, pending: &spaceReplacement{}}
	var methods []string
	api.client = &http.Client{Transport: dnsTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		methods = append(methods, r.Method)
		switch r.Method {
		case "GET":
			if len(methods) == 1 {
				io.WriteString(w, dnsFixtures["spaceship"].list)
			} else {
				io.WriteString(w, `{"total":2,"items":[{"name":"svc","type":"A","address":"1.1.1.1"},{"name":"svc","type":"A","address":"8.8.8.8"}]}`)
			}
		case "DELETE":
			if len(methods) == 3 {
				w.WriteHeader(503)
			}
		}
		return w.Result(), nil
	})}
	publish := func(ctx context.Context) error {
		return api.publish(ctx, dnsAdapters[api.provider], "svc.lab.example", "A", "1.1.1.1")
	}
	if publish(t.Context()) == nil || publish(t.Context()) != nil || publish(t.Context()) == nil || strings.Join(methods, " ") != "GET PUT DELETE GET DELETE GET" {
		t.Fatal(methods)
	}
}
