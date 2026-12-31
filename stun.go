package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

const cookie = 0x2112a442
const bindingLifetime = 40 * time.Second

var errBinding = errors.New("STUN 响应无效")
var errSourceRewrite = errors.New("源端口修改失败，请检查 fw4 的 srcnat 链及 nftables 支持")

// Probe the configured servers from an ephemeral port. Never publish the
// probe's mapping or compete for the live binding's source port.
func (g *gateway) testServers(parent context.Context, s section) string {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	family := s.get("family", ipv4)
	name := g.routes[family].wan
	if s["lookup"] != "" {
		name, _, _ = strings.Cut(s["lookup"], " | ")
	}
	data := readInterface(ctx, name)
	group := routeGroup{family: family, routes: []section{s}, lookups: map[string]interfaceStatus{name: data}, blockedDevices: make(map[string]bool), stunFilters: g.config.stunFilters}
	group.checkBindingZones(ctx)
	link := group.ruleUplink(s, data.uplink(family == ipv6))
	if !link.addr.IsValid() || link.device == "" {
		return "STUN 测试 · 指定出口不可用"
	}
	probe := maps.Clone(s)
	probe["port"] = "0"
	delete(probe, "rewrite_source")
	servers := strings.Fields(s["server"])
	buf := make([]byte, 4096)
	tried := 0
	for i, server := range servers {
		if ctx.Err() != nil {
			break
		}
		start := time.Now()
		tried++
		conn, err := openBinding(ctx, probe, link, server)
		if err != nil {
			continue
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		addr, err := binding(conn, s["proto"] == "udp", buf, time.Duration(s.number("timeout", 4))*time.Second)
		stop()
		conn.Close()
		if err == nil && addr.Addr().Is6() == link.addr.Is6() {
			return fmt.Sprintf("STUN 测试 · 第 %d/%d 台应答 · %d ms", i+1, len(servers), time.Since(start).Milliseconds())
		}
	}
	return fmt.Sprintf("STUN 测试 · 已试 %d/%d 台，未取得有效应答", tried, len(servers))
}

// ControlContext runs after DNS resolution and before the initial SYN. The
// kernel keeps the translation in conntrack for the lifetime of this flow.
func installSourceRewrite(ctx context.Context, s section, link uplink, address string) error {
	peer, err := netip.ParseAddrPort(address)
	if err != nil || peer.Addr().Is6() != link.addr.Is6() || peer.Addr().Zone() != "" || !deviceName.MatchString(link.device) {
		return errors.New("源端口修改的接口或目标地址无效")
	}
	h := sourceRewriteHook(s.get("family", ipv4))
	key := fmt.Sprintf("%q . %s . %d . %s . %d", link.device, link.addr, s.number("port", 0), peer.Addr(), peer.Port())
	batch := fmt.Sprintf("destroy element inet fw4 %s { %s }\nadd element inet fw4 %s { %s timeout 15s : %s . %d }\n",
		h.name, key, h.name, key, link.addr, s.number("dest", 0))
	return withFW4Lock(ctx, func(ctx context.Context) error {
		rules, err := applyNFT(ctx, "list chain inet fw4 srcnat\n")
		if err != nil || !h.attached(rules) {
			return errors.New("源端口修改规则未就绪")
		}
		_, err = applyNFT(ctx, batch)
		return err
	})
}

// A connected socket accepts only the STUN peer. It never listens for or relays user traffic.
func openBinding(ctx context.Context, s section, link uplink, server string) (net.Conn, error) {
	ip, port := net.IP(link.addr.AsSlice()), s.number("port", 0)
	d := net.Dialer{Timeout: time.Duration(s.number("timeout", 4)) * time.Second}
	if s["proto"] == "udp" {
		d.LocalAddr = &net.UDPAddr{IP: ip, Port: port}
	} else {
		d.LocalAddr = &net.TCPAddr{IP: ip, Port: port}
	}
	if s["proto"] == "tcp" || s["lookup"] != "" {
		d.ControlContext = func(ctx context.Context, _, address string, raw syscall.RawConn) error {
			var optErr error
			err := raw.Control(func(fd uintptr) {
				if s["lookup"] != "" || s["rewrite_source"] == "1" {
					optErr = syscall.BindToDevice(int(fd), link.device)
				}
				if optErr == nil && s["proto"] == "tcp" {
					optErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				}
			})
			if err != nil {
				return err
			}
			if optErr != nil || s["rewrite_source"] != "1" {
				return optErr
			}
			if err := installSourceRewrite(ctx, s, link, address); err != nil {
				return errors.Join(errSourceRewrite, err)
			}
			return nil
		}
	}
	family := "4"
	if link.addr.Is6() {
		family = "6"
	}
	c, err := d.DialContext(ctx, s["proto"]+family, server)
	if tcp, ok := c.(*net.TCPConn); ok {
		tcp.SetLinger(0)
	}
	return c, err
}
func binding(c net.Conn, udp bool, buf []byte, timeout time.Duration) (netip.AddrPort, error) {
	var req [20]byte
	req[1] = 1
	binary.BigEndian.PutUint32(req[4:], cookie)
	rand.Read(req[8:])
	c.SetDeadline(time.Now().Add(timeout))
	var none netip.AddrPort
	if _, err := c.Write(req[:]); err != nil {
		return none, err
	}
	if udp {
		n, err := c.Read(buf)
		if err != nil {
			return none, err
		}
		return mappedAddress(req, buf[:n])
	}
	if _, err := io.ReadFull(c, buf[:20]); err != nil {
		return none, err
	}
	n := 20 + int(binary.BigEndian.Uint16(buf[2:]))
	if n > len(buf) {
		return none, errBinding
	}
	if _, err := io.ReadFull(c, buf[20:n]); err != nil {
		return none, err
	}
	return mappedAddress(req, buf[:n])
}
func mappedAddress(req [20]byte, msg []byte) (netip.AddrPort, error) {
	var found netip.AddrPort
	if len(msg) < 20 || len(msg)%4 != 0 || binary.BigEndian.Uint16(msg) != 0x0101 || int(binary.BigEndian.Uint16(msg[2:])) != len(msg)-20 || string(msg[4:20]) != string(req[4:]) {
		return found, errBinding
	}
	for data := msg[20:]; len(data) > 0; {
		kind := binary.BigEndian.Uint16(data)
		size := int(binary.BigEndian.Uint16(data[2:]))
		next := 4 + (size+3)&^3
		if next > len(data) {
			return netip.AddrPort{}, errBinding
		}
		if (kind == 1 || kind == 0x20) && ((size == 8 && data[5] == 1) || (size == 20 && data[5] == 2)) {
			port := binary.BigEndian.Uint16(data[6:])
			var raw [16]byte
			ip := raw[:size-4]
			copy(ip, data[8:8+len(ip)])
			if kind == 0x20 {
				port ^= cookie >> 16
				// RFC 8489 §14.2: IPv6 uses the cookie and all 96 transaction ID bits.
				for i := range ip {
					ip[i] ^= req[4+i]
				}
			}
			if a, ok := netip.AddrFromSlice(ip); ok && port != 0 && !a.Is4In6() && a.IsGlobalUnicast() {
				found = netip.AddrPortFrom(a, port)
				if kind == 0x20 {
					return found, nil
				}
			}
		}
		data = data[next:]
	}
	if !found.IsValid() {
		return found, errBinding
	}
	return found, nil
}

type observation struct {
	name   string
	mapped netip.AddrPort
	at     time.Time
	value  string // Canonical DDNS record set.
	server int    // One-based position in a multi-server rule, zero for a single server.
}

type bindingEvent struct {
	observation
	done          <-chan struct{}
	rewriteFailed bool
}

// Keep an independent TCP session on the same local port. This peer can
// be an ordinary TCP service. Only Binding responses establish public endpoints.
func keepTCP(ctx context.Context, s section, link uplink, targets []string) {
	delay := time.Duration(s.number("interval", 15)) * time.Second
	for i := 0; ctx.Err() == nil; i++ {
		conn, err := openBinding(ctx, s, link, targets[i%len(targets)])
		if err == nil {
			tcp := conn.(*net.TCPConn)
			if tcp.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: delay, Interval: delay, Count: 2}) == nil {
				stop := context.AfterFunc(ctx, func() { tcp.Close() })
				// Drain a short banner, but never consume an unbounded stream.
				io.CopyN(io.Discard, tcp, 4096)
				stop()
			}
			tcp.Close()
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return
		}
	}
}

func maintainBinding(ctx context.Context, s section, link uplink, events chan<- bindingEvent) {
	var conn net.Conn
	var keeperDone chan struct{}
	defer func() {
		if keeperDone != nil {
			<-keeperDone
		}
	}()
	var last time.Time
	// Each binding has one reader. Only the decoded address leaves this goroutine.
	buf := make([]byte, 4096)
	udp := s["proto"] == "udp"
	servers := strings.Fields(s["server"])
	attempts := s.number("attempts", 2)
	timeout := time.Duration(s.number("timeout", 4)) * time.Second
	index := 0
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	for ctx.Err() == nil {
		var addr netip.AddrPort
		var err error
		// Reconnect a closed keepalive once before moving on. Limit new dials
		// per round even when a rule has a long list of unavailable servers.
		for dials := 0; dials < attempts; {
			if conn == nil {
				dials++
				conn, err = openBinding(ctx, s, link, servers[index])
				if err != nil {
					if len(servers) == 1 || ctx.Err() != nil {
						break
					}
					index = (index + 1) % len(servers)
					continue
				}
			}
			current := conn
			stop := context.AfterFunc(ctx, func() { current.Close() })
			addr, err = binding(conn, udp, buf, timeout)
			stop()
			if err == nil && addr.Addr().Is6() != link.addr.Is6() {
				addr, err = netip.AddrPort{}, errBinding
			}
			if err == nil {
				break
			}
			conn.Close()
			conn = nil
			if ctx.Err() != nil {
				return
			}
			// A TCP peer may close immediately after a valid response. Keep it
			// for one reconnect only if the previous socket hit EOF or reset.
			var timeout net.Error
			if udp || dials > 0 || errors.Is(err, errBinding) || (errors.As(err, &timeout) && timeout.Timeout()) {
				index = (index + 1) % len(servers)
			}
		}
		delay := time.Duration(s.number("interval", 15)) * time.Second
		if err == nil {
			last = time.Now()
			if !udp && keeperDone == nil && s["keepalive"] != "off" {
				if targets := strings.Fields(s["keepalive"]); len(targets) > 0 {
					keeperDone = make(chan struct{})
					go func() { defer close(keeperDone); keepTCP(ctx, s, link, targets) }()
				}
			}
		} else {
			delay = time.Duration(s.number("retry_interval", 5)) * time.Second
		}
		if err == nil || time.Since(last) >= bindingLifetime {
			update := observation{name: s.id(), mapped: addr, at: last}
			if len(servers) > 1 && err == nil {
				update.server = index + 1
			}
			select {
			case events <- bindingEvent{observation: update, done: ctx.Done(), rewriteFailed: errors.Is(err, errSourceRewrite)}:
			case <-ctx.Done():
				return
			}
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return
		}
	}
}
