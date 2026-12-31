package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"qingdu/internal/wanprobe"
)

func TestProbeUsesCurrentExternalEndpoint(t *testing.T) {
	forward := section{".name": "direct", ".type": "forward", "port": "22153", "proto": "tcp"}
	stun := section{".name": "mapped", ".type": "stun", "port": "22153", "proto": "udp"}
	r := newRouteGroup(ipv4, &settings{})
	r.routes = []section{forward, stun}
	wan := uplink{"wan-device", netip.MustParseAddr("100.64.20.1")}
	public := netip.AddrPortFrom(netip.AddrFrom4([4]byte{11, 99, 123, 10}), 2894)
	active := map[string]observation{stun.id(): {mapped: public, at: time.Now()}}
	changed := make(chan struct{}, 1)
	r.report(wan, active, nil, changed)
	directCheck, stunCheck := &publicCheck{rule: forward}, &publicCheck{rule: stun}
	r.setChecks([]*publicCheck{directCheck, stunCheck})
	if _, _, ok := directCheck.begin(); ok || !strings.Contains(directCheck.status(), "上游端口映射") {
		t.Fatalf("shared WAN is not a public forward endpoint: %s", directCheck.status())
	}
	if target, _, ok := stunCheck.begin(); !ok || target.Address != public || target.Protocol != "udp" {
		t.Fatalf("STUN must use the mapped address and port, got %+v", target)
	}
	stunCheck.result = "old success"
	moved := netip.AddrPortFrom(public.Addr(), 3156)
	active[stun.id()] = observation{mapped: moved, at: time.Now()}
	r.report(wan, active, nil, changed)
	if status := stunCheck.status(); !strings.Contains(status, moved.String()) || !strings.HasPrefix(status, "待检测") {
		t.Fatalf("status after mapping change: %s", status)
	}
	r.report(wan, active, errors.New("sync failed"), changed)
	if stunCheck.target.IsValid() {
		t.Fatal("mapping is not ready after a failed firewall update")
	}
	r.report(wan, nil, nil, changed)
	if stunCheck.target.IsValid() {
		t.Fatal("expired mapping is not a probe target")
	}
}

func TestProbeResponseMustMatchRequest(t *testing.T) {
	for _, mode := range []string{"tcp", "udp", "no_reply", "http", "mismatch", "unexpected", "unauthenticated"} {
		t.Run(mode, func(t *testing.T) {
			protocol := "tcp"
			if mode == "udp" || mode == "no_reply" {
				protocol = "udp"
			}
			target := wanprobe.Target{Protocol: protocol, Address: netip.AddrPortFrom(netip.AddrFrom4([4]byte{11, 99, 123, 10}), 2894)}
			token := strings.Repeat("a", 32)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req wanprobe.Request
				if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+token ||
					json.NewDecoder(r.Body).Decode(&req) != nil || !req.Valid() || req.Target != target {
					t.Error("invalid probe request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				result := wanprobe.Reachable
				switch mode {
				case "http":
					w.Write([]byte("{}"))
					return
				case "mismatch":
					req.Address = netip.AddrPortFrom(req.Address.Addr(), 22153)
				case "unexpected":
					result = "unknown"
				case "no_reply":
					result = wanprobe.NoReply
				case "unauthenticated":
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				json.NewEncoder(w).Encode(wanprobe.Response{Request: req, Result: result})
			}))
			defer srv.Close()
			original := apiClient
			apiClient = srv.Client()
			t.Cleanup(func() { apiClient = original })
			got, err := requestProbe(context.Background(), srv.URL, token, target)
			switch mode {
			case "tcp", "udp":
				if err != nil || !strings.HasPrefix(got, "公网可达") {
					t.Fatalf("probe success: %q, %v", got, err)
				}
			case "no_reply":
				if err != nil || !strings.HasPrefix(got, "未确认可达") {
					t.Fatalf("UDP timeout: %q, %v", got, err)
				}
			default:
				if err == nil {
					t.Fatalf("accepted invalid response: %q", got)
				}
			}
		})
	}
}
