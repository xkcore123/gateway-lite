package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestAndroidRecordAnswers(t *testing.T) {
	name := dnsmessage.MustNewName("_stun.test.example.")
	target := dnsmessage.MustNewName("mapped.test.example.")
	other := dnsmessage.MustNewName("other.test.example.")
	header := func(n dnsmessage.Name) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET}
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: header(other), Body: &dnsmessage.TXTResource{TXT: []string{"irrelevant"}}},
			{Header: header(target), Body: &dnsmessage.TXTResource{TXT: []string{"tcp://1.1.", "1.1:443"}}},
			{Header: header(name), Body: &dnsmessage.CNAMEResource{CNAME: target}},
		},
	}
	pack := func() []byte {
		b, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if a, err := decodeAnswer(pack(), name.String(), dnsmessage.TypeTXT); err != nil || !slices.Equal(a.txt, []string{"tcp://1.1.1.1:443"}) {
		t.Fatal(a, err)
	}
	if _, err := decodeAnswer(pack(), other.String(), dnsmessage.TypeTXT); err == nil {
		t.Fatal("wrong question name")
	}
	if _, err := decodeAnswer(pack(), name.String(), dnsmessage.TypeAAAA); err == nil {
		t.Fatal("wrong question type")
	}
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	msg.Questions[0].Type = dnsmessage.TypeAAAA
	msg.Answers[1] = dnsmessage.Resource{Header: header(target), Body: &dnsmessage.AAAAResource{AAAA: v6.As16()}}
	if a, err := decodeAnswer(pack(), name.String(), dnsmessage.TypeAAAA); err != nil || !slices.Equal(a.ipv6, []netip.Addr{v6}) {
		t.Fatal(a, err)
	}
	msg.Answers = nil
	for _, code := range []dnsmessage.RCode{dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError, dnsmessage.RCodeServerFailure} {
		msg.RCode = code
		if _, err := decodeAnswer(pack(), name.String(), dnsmessage.TypeAAAA); lookupFailed(err) != (code == dnsmessage.RCodeServerFailure) {
			t.Fatal(code, err)
		}
	}
}

func TestDefaultNetworkHandle(t *testing.T) {
	const header = "Active default network: 101\n"
	const vpn = "  NetworkAgentInfo{network{110}  handle{222}  ni{VPN CONNECTED}\n"
	const wifi = "  NetworkAgentInfo{network{101}  handle{333}  ni{WIFI CONNECTED}\n"
	const mobile = "  NetworkAgentInfo{network{101}  handle{444}  ni{MOBILE[LTE] CONNECTED}\n"
	for data, want := range map[string]uint64{
		header + vpn + wifi: 333, header + mobile + vpn: 444,
		vpn + wifi: 0, header + vpn: 0, header + strings.Replace(wifi, "WIFI", "VPN", 1): 0,
		header + strings.Replace(wifi, "333", "0", 1):    0,
		header + strings.Replace(wifi, "333", "bad", 1):  0,
		header + strings.Replace(wifi, "101", "1010", 1): 0,
	} {
		handle, err := defaultNetworkHandle(data)
		if handle != want || (err != nil) != (want == 0) {
			t.Fatalf("network handle %d, error %v, want %d", handle, err, want)
		}
	}
}

func TestTXTRecordName(t *testing.T) {
	label := strings.Repeat("a", 62)
	for _, name := range []string{"_stun.lab.example", "_stun._tcp.lab.example", "_" + label + ".example"} {
		if !recordName(name, true) || domain(name) {
			t.Fatal(name)
		}
		if _, err := resolver("127.0.0.1:853", name); err == nil {
			t.Fatal("invalid DoT name")
		}
	}
	for _, name := range []string{"_.example", "__x.example", "_a_b.example", "_a..example", "_-a.example", "_" + label + "x.example", strings.Repeat(label+".", 4) + "xx", "127.0.0.1"} {
		if recordName(name, true) {
			t.Fatal(name)
		}
	}
}

func TestEndpointValidation(t *testing.T) {
	for _, records := range [][]string{{"tcp://192.168.50.1:443"}, {"tcp://100.64.1.1:80"}, {"tcp://1.1.1.1:0"}, {"tcp://[::1]:80"}, {"udp://1.1.1.1:81"}, {"tcp://1.1.1.1:1", "tcp://1.1.1.1:2"}} {
		if _, err := stunAddress(records); err == nil {
			t.Fatal("ambiguous or unsafe TXT", records)
		}
	}
	if addr, err := stunAddress([]string{"other", "tcp://1.1.1.1:49152"}); err != nil || addr.String() != "1.1.1.1:49152" {
		t.Fatal(addr, err)
	}
}

func TestPreferenceAndFallback(t *testing.T) {
	e := endpoints{v6: []netip.AddrPort{netip.MustParseAddrPort("[2606:4700:4700::1111]:8443")}, v4: netip.MustParseAddrPort("1.1.1.1:49152")}
	for _, ipv6Works := range []bool{true, false} {
		var calls []string
		b := bridge{dial: func(_ context.Context, network, addr string) (net.Conn, error) {
			calls = append(calls, network)
			if network == "tcp6" && !ipv6Works {
				return nil, errors.New("no IPv6")
			}
			c, other := net.Pipe()
			other.Close()
			return c, nil
		}}
		c, peer := b.connect(t.Context(), e)
		if c == nil {
			t.Fatal("failed to connect")
		}
		c.Close()
		if ipv6Works && (peer != e.v6[0] || !slices.Equal(calls, []string{"tcp6"})) || !ipv6Works && (peer != e.v4 || !slices.Equal(calls, []string{"tcp6", "tcp4"})) {
			t.Fatal(calls, peer)
		}
	}
}

func TestSharedListenersRespectManualFamily(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var listeners []localEntry
	entries := make(map[int]localEntry)
	for _, family := range []string{"", "tcp4", "tcp6"} {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		entry := localEntry{ln, family}
		listeners = append(listeners, entry)
		entries[ln.Addr().(*net.TCPAddr).Port] = entry
	}
	var lookups atomic.Int32
	var fail6 atomic.Bool
	b := bridge{interval: time.Minute, sessions: make(map[net.Conn]netip.AddrPort)}
	b.lookup = func(context.Context) endpoints {
		lookups.Add(1)
		return endpoints{
			v6: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::42]:8443")},
			v4: netip.MustParseAddrPort("192.0.2.42:49152"),
		}
	}
	b.dial = func(_ context.Context, network, address string) (net.Conn, error) {
		if network == "tcp6" && fail6.Load() {
			return nil, errors.New("no IPv6")
		}
		local, peer := net.Pipe()
		go func() {
			defer peer.Close()
			io.WriteString(peer, address)
		}()
		return local, nil
	}
	done := make(chan error, 1)
	s := server{bridge: &b, entries: entries}
	go func() { done <- s.serve(ctx, nil) }()
	check := func(index int, want string) {
		t.Helper()
		entry := listeners[index]
		c, err := net.DialTimeout("tcp4", entry.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		got, err := io.ReadAll(c)
		if err != nil || string(got) != want {
			t.Fatalf("%s: want %q, got %q, %v", entry.family, want, got, err)
		}
	}
	check(0, "[2001:db8::42]:8443")
	check(1, "192.0.2.42:49152")
	check(2, "[2001:db8::42]:8443")
	if lookups.Load() != 1 {
		t.Fatal("local ports did not share answers")
	}
	fail6.Store(true)
	check(0, "192.0.2.42:49152")
	b.mu.Lock()
	b.checked = time.Time{}
	b.mu.Unlock()
	check(2, "") // Even after a refresh, IPv6-only must not dial IPv4.
	check(1, "192.0.2.42:49152")
	fail6.Store(false)
	check(0, "[2001:db8::42]:8443")
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("listeners did not stop")
	}
}

func TestReloadKeepsWorkingSockets(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	path := t.TempDir() + "/mobile.conf"
	s := server{
		configPath: path,
		defaults:   options{listen: port, port: 8443, interval: time.Minute},
		entries:    map[int]localEntry{port: {Listener: listener}},
	}
	write := func(config string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("host=host.example\r\ntxt=_stun.old.example\r\n")
	if err := s.apply(); err != nil || s.current.txt != "_stun.old.example" {
		t.Fatal(s.current, err)
	}
	first := s.bridge
	if err := s.apply(); err != nil || first != s.bridge {
		t.Fatal("unchanged configuration reset the bridge", err)
	}
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	for _, extra := range []string{"listen4=" + strconv.Itoa(port), "listen6=" + strconv.Itoa(busy.Addr().(*net.TCPAddr).Port), "bogus=1", "interval=2s", "dns=bad"} {
		write("host=new.example\n" + extra)
		if err := s.apply(); err == nil || first != s.bridge || s.current.host != "host.example" || s.entries[port].Listener != listener {
			t.Fatal("failed reload replaced the working configuration", extra, err)
		}
	}
	write("host=new.example\ninterval=20s")
	if err := s.apply(); err != nil || s.current.txt != "new.example" || s.bridge == first || s.entries[port].Listener != listener || s.bridge.interval != 20*time.Second {
		t.Fatal("valid reload did not replace settings", s.current, err)
	}
}

func TestPartialResolverFailure(t *testing.T) {
	if lookupFailed(&net.DNSError{IsNotFound: true}) || !lookupFailed(context.DeadlineExceeded) {
		t.Fatal("resolver failure classification")
	}
	old := netip.MustParseAddrPort("1.1.1.1:49001")
	v6 := netip.MustParseAddrPort("[2606:4700:4700::1111]:8443")
	answer := endpoints{v4: old}
	b := bridge{interval: time.Minute, lookup: func(context.Context) endpoints { return answer }}
	b.targets(t.Context(), false)
	answer = endpoints{v6: []netip.AddrPort{v6}, failed4: true}
	b.checked = time.Time{}
	if e := b.targets(t.Context(), true); e.v4 != old || !slices.Contains(e.v6, v6) {
		t.Fatal(e)
	}
	b.checked, b.valid4 = time.Time{}, time.Now().Add(-6*time.Minute)
	if b.targets(t.Context(), true).v4.IsValid() {
		t.Fatal("expired mapping reused")
	}
	b.checked = time.Time{}
	answer = endpoints{}
	if len(b.targets(t.Context(), true).v6) > 0 {
		t.Fatal("withdrawn AAAA reused")
	}
}

func TestBridgeRefreshAndReconnect(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var port atomic.Uint32
	port.Store(40001)
	b := bridge{interval: time.Hour, sessions: make(map[net.Conn]netip.AddrPort), lookup: func(context.Context) endpoints {
		p := port.Load()
		if p == 0 {
			return endpoints{}
		}
		return endpoints{v4: netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), uint16(p))}
	}, dial: func(_ context.Context, _, addr string) (net.Conn, error) {
		c, other := net.Pipe()
		go func() { defer other.Close(); io.WriteString(other, addr); io.Copy(other, other) }()
		return c, nil
	}}
	done := make(chan error, 1)
	s := server{bridge: &b, entries: map[int]localEntry{listener.Addr().(*net.TCPAddr).Port: {Listener: listener}}}
	go func() { done <- s.serve(ctx, nil) }()
	dial := func(want string) net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp4", listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != want {
			t.Fatal(string(buf), err)
		}
		return c
	}
	refresh := func(p uint32) {
		port.Store(p)
		b.mu.Lock()
		b.checked = time.Time{}
		b.mu.Unlock()
		b.targets(ctx, true)
	}
	first := dial("1.1.1.1:40001")
	refresh(0)
	io.WriteString(first, "ok")
	var buf [2]byte
	if _, err := io.ReadFull(first, buf[:]); err != nil || string(buf[:]) != "ok" {
		t.Fatal("DNS failure interrupted healthy session")
	}
	refresh(40002)
	if _, err := first.Read(buf[:]); !errors.Is(err, io.EOF) {
		t.Fatal("stale endpoint not retired", err)
	}
	dial("1.1.1.1:40002")
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("bridge did not stop")
	}
}
