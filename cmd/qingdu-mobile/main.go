// qingdu-mobile is the phone-side TCP endpoint. It is built separately from
// the OpenWrt packages and only listens on the IPv4 loopback interface.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"qingdu/internal/wanprobe"
)

const minRefresh = 5 * time.Second

func domain(name string) bool { return recordName(name, false) }

func recordName(name string, txt bool) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) > 63 {
			return false
		}
		if txt {
			label = strings.TrimPrefix(label, "_")
		}
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func resolver(server, tlsName string) (*net.Resolver, error) {
	endpoint, err := netip.ParseAddrPort(server)
	if err != nil || endpoint.Port() == 0 || endpoint.Addr().IsUnspecified() || endpoint.Addr().IsMulticast() {
		return nil, errors.New("-dns 请填写可信 DNS 的 IP:端口，IPv6 需加方括号")
	}
	if tlsName != "" && !domain(tlsName) {
		return nil, errors.New("-dns-tls 请填写 DNS 服务器的证书域名")
	}
	// Android shell programs cannot rely on /etc/resolv.conf. Bootstrap
	// directly by IP, including when DNS over TLS is selected.
	dialer := newDialer()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if tlsName != "" {
			d := tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: tlsName, MinVersion: tls.VersionTLS12}}
			return d.DialContext(ctx, "tcp", endpoint.String())
		}
		return dialer.DialContext(ctx, network, endpoint.String())
	}}, nil
}

func stunAddress(records []string) (netip.AddrPort, error) {
	var endpoint netip.AddrPort
	for _, record := range records {
		value, ok := strings.CutPrefix(record, "tcp://")
		if !ok {
			continue
		}
		addr, err := netip.ParseAddrPort(value)
		if err != nil || !addr.Addr().Is4() || !wanprobe.PublicAddr(addr.Addr()) || addr.Port() == 0 {
			return netip.AddrPort{}, errors.New("TXT 端点无效")
		}
		if endpoint.IsValid() && endpoint != addr {
			return netip.AddrPort{}, errors.New("TXT 含多个不同的 TCP 端点")
		}
		endpoint = addr
	}
	if !endpoint.IsValid() {
		return endpoint, errors.New("缺少 TCP 映射 TXT")
	}
	return endpoint, nil
}

type endpoints struct {
	v6               []netip.AddrPort
	v4               netip.AddrPort
	failed6, failed4 bool
	txtError         error
}

// Restrict only the per-connection copy. All three local ports share the
// same DNS answers, refresh timer, connection limit and active sessions.
func (e endpoints) forFamily(family string) endpoints {
	switch family {
	case "tcp4":
		e.v6 = nil
	case "tcp6":
		e.v4 = netip.AddrPort{}
	}
	return e
}

// NODATA and NXDOMAIN withdraw candidates for new sessions. Only transient
// resolver errors may reuse a recent answer, independently per family.
func lookupFailed(err error) bool {
	var dnsErr *net.DNSError
	return err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound)
}

func (e endpoints) superseded(peer netip.AddrPort) bool {
	// A DNS outage or missing record is not evidence of a replacement.
	if peer.Addr().Is4() {
		return e.v4.IsValid() && e.v4 != peer
	}
	return len(e.v6) > 0 && !slices.Contains(e.v6, peer)
}

type recordResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
	LookupTXT(context.Context, string) ([]string, error)
}

func lookup(ctx context.Context, r recordResolver, host, txt string, port uint16) endpoints {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var result endpoints
	var wg sync.WaitGroup
	wg.Go(func() {
		ips, err := r.LookupNetIP(ctx, "ip6", host+".")
		if err != nil {
			result.failed6 = lookupFailed(err)
			return
		}
		for _, ip := range ips {
			endpoint := netip.AddrPortFrom(ip, port)
			if ip.Is6() && wanprobe.PublicAddr(ip) && !slices.Contains(result.v6, endpoint) {
				result.v6 = append(result.v6, endpoint)
			}
		}
	})
	wg.Go(func() {
		records, err := r.LookupTXT(ctx, txt+".")
		result.failed4 = lookupFailed(err)
		if err == nil {
			result.v4, result.txtError = stunAddress(records)
		}
	})
	wg.Wait()
	return result
}

func (e endpoints) summary() string {
	v6 := fmt.Sprintf("%d 个公网候选", len(e.v6))
	if e.failed6 {
		v6 = "查询失败"
	}
	v4 := "无记录"
	switch {
	case e.failed4:
		v4 = "查询失败"
	case e.txtError != nil:
		v4 = e.txtError.Error()
	case e.v4.IsValid():
		v4 = "TCP 映射可用"
	}
	return "AAAA · " + v6 + "；TXT · " + v4
}

type bridge struct {
	lookup         func(context.Context) endpoints
	dial           func(context.Context, string, string) (net.Conn, error)
	interval       time.Duration
	refresh        sync.Mutex
	mu             sync.Mutex
	current        endpoints
	checked        time.Time
	valid6, valid4 time.Time
	sessions       map[net.Conn]netip.AddrPort
	lastRoute      string
}

// Record transitions only. No destination, domain or per-connection traffic log.
func (b *bridge) report(route string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if route != b.lastRoute {
		b.lastRoute = route
		log.Print(route)
	}
}

// Collapse concurrent first connections and failed-dial refreshes into a
// single DNS round. Idle phones send no periodic DNS traffic.
func (b *bridge) targets(ctx context.Context, force bool) endpoints {
	b.refresh.Lock()
	defer b.refresh.Unlock()
	b.mu.Lock()
	saved, checked := b.current, b.checked
	b.mu.Unlock()
	age := b.interval
	if force || saved.failed4 || saved.failed6 || len(saved.v6) == 0 && !saved.v4.IsValid() {
		age = minRefresh
	}
	if time.Since(checked) < age || ctx.Err() != nil {
		return saved
	}
	next := b.lookup(ctx)
	var retired []net.Conn
	b.mu.Lock()
	b.checked = time.Now()
	if !next.failed6 {
		b.valid6 = b.checked
	} else if b.checked.Sub(b.valid6) < 5*time.Minute {
		next.v6 = saved.v6
	}
	if !next.failed4 {
		b.valid4 = b.checked
	} else if b.checked.Sub(b.valid4) < 5*time.Minute {
		next.v4 = saved.v4
	}
	b.current = next
	for conn, peer := range b.sessions {
		if next.superseded(peer) {
			retired = append(retired, conn)
		}
	}
	b.mu.Unlock()
	for _, conn := range retired {
		conn.Close()
	}
	if !slices.Equal(saved.v6, next.v6) || saved.v4 != next.v4 {
		log.Printf("地址更新 · IPv6 候选 %d · IPv4 映射可用 %t · 旧连接 %d", len(next.v6), next.v4.IsValid(), len(retired))
	}
	return next
}

func (b *bridge) connect(ctx context.Context, targets endpoints) (net.Conn, netip.AddrPort) {
	// Bound the total IPv6 head start, even for hosts with many AAAA records.
	candidates := targets.v6
	if targets.v4.IsValid() {
		candidates = append(slices.Clip(candidates), targets.v4)
	}
	deadline := time.Now().Add(1800 * time.Millisecond)
	for _, peer := range candidates {
		network := "tcp6"
		timeout := min(time.Until(deadline), 1200*time.Millisecond)
		if peer.Addr().Is4() {
			network, timeout = "tcp4", 4*time.Second
		}
		if ctx.Err() != nil || timeout <= 0 {
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, timeout)
		conn, err := b.dial(attempt, network, peer.String())
		cancel()
		if err == nil {
			return conn, peer
		}
	}
	return nil, netip.AddrPort{}
}

func (b *bridge) forward(ctx context.Context, local net.Conn, family string) {
	defer local.Close()
	answers := b.targets(ctx, false)
	targets := answers.forFamily(family)
	upstream, peer := b.connect(ctx, targets)
	if upstream == nil && ctx.Err() == nil {
		previous := targets
		answers = b.targets(ctx, true)
		targets = answers.forFamily(family)
		if !slices.Equal(previous.v6, targets.v6) || previous.v4 != targets.v4 {
			upstream, peer = b.connect(ctx, targets)
		}
	}
	if upstream == nil {
		message := "TCP 拨号失败"
		if len(targets.v6) == 0 && !targets.v4.IsValid() {
			message = "无可用端点"
		}
		b.report(routeLabel(family) + " · " + message + " · " + answers.summary())
		return
	}
	defer upstream.Close()
	b.mu.Lock()
	if b.current.superseded(peer) {
		b.mu.Unlock()
		return
	}
	b.sessions[upstream] = peer
	b.mu.Unlock()
	switch {
	case family != "":
		b.report("新连接使用" + routeLabel(family))
	case peer.Addr().Is6():
		b.report("新连接使用 IPv6")
	case len(targets.v6) > 0:
		b.report("IPv6 连接失败，新连接使用 IPv4 STUN 映射")
	default:
		b.report("无 IPv6 候选，新连接使用 IPv4 STUN 映射")
	}
	defer func() { b.mu.Lock(); delete(b.sessions, upstream); b.mu.Unlock() }()
	closeBoth := func() { local.Close(); upstream.Close() }
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	// Never replay stream bytes at another endpoint. Closing a replaced
	// transport makes the local client establish a fresh protocol session.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.Copy(upstream, local)
		if err == nil {
			if tcp, ok := upstream.(*net.TCPConn); ok && tcp.CloseWrite() == nil {
				return
			}
		}
		closeBoth()
	}()
	io.Copy(local, upstream)
	closeBoth()
	<-done
}

func routeLabel(family string) string {
	switch family {
	case "tcp4":
		return "指定 IPv4（STUN）"
	case "tcp6":
		return "指定 IPv6（AAAA）"
	default:
		return "IPv6 优先"
	}
}

type localEntry struct {
	net.Listener
	family string
}

// Keep a working set of sockets until the full replacement can listen. A
// reused port can even switch families without closing the listening socket.
func (o options) listeners(old map[int]localEntry) (map[int]localEntry, error) {
	next := make(map[int]localEntry)
	for _, spec := range []struct {
		port   int
		family string
	}{{o.listen, ""}, {o.listen4, "tcp4"}, {o.listen6, "tcp6"}} {
		if spec.port == 0 {
			continue
		}
		listener := old[spec.port].Listener
		if listener == nil {
			var err error
			listener, err = net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(spec.port)))
			if err != nil {
				for port, entry := range next {
					if old[port].Listener == nil {
						entry.Close()
					}
				}
				return nil, fmt.Errorf("%s 本地监听失败 · %w", routeLabel(spec.family), err)
			}
		}
		next[spec.port] = localEntry{listener, spec.family}
	}
	return next, nil
}

type accepted struct {
	port     int
	listener net.Listener
	conn     net.Conn
	err      error
}

func accept(ctx context.Context, port int, listener net.Listener, arrivals chan<- accepted) {
	for {
		conn, err := listener.Accept()
		select {
		case arrivals <- accepted{port, listener, conn, err}:
			if err != nil {
				return
			}
		case <-ctx.Done():
			if conn != nil {
				conn.Close()
			}
			return
		}
	}
}

type server struct {
	defaults, current      options
	configPath, statusPath string
	bridge                 *bridge
	entries                map[int]localEntry
}

func (s *server) result(message string) {
	log.Print(message)
	if s.statusPath == "" {
		return
	}
	// The KernelSU action waits for a complete acknowledgement, including
	// invalid configuration or a busy port, before it reports success.
	tmp := s.statusPath + ".new"
	if err := os.WriteFile(tmp, []byte(message+"\n"), 0600); err == nil {
		if os.Rename(tmp, s.statusPath) == nil {
			return
		}
		os.Remove(tmp)
	}
	log.Print("写入重载结果失败")
}

func (s *server) apply() error {
	next, err := s.defaults.load(s.configPath)
	if err != nil {
		return err
	}
	if next == s.current && s.bridge != nil {
		return nil
	}
	b, err := next.newBridge()
	if err != nil {
		return err
	}
	entries, err := next.listeners(s.entries)
	if err != nil {
		return err
	}
	s.current, s.bridge, s.entries = next, b, entries
	return nil
}

func (s *server) serve(parent context.Context, reload <-chan os.Signal) error {
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	timer := time.NewTicker(s.bridge.interval)
	defer func() {
		timer.Stop()
		cancel()
		for _, entry := range s.entries {
			entry.Close()
		}
		wg.Wait()
	}()
	arrivals := make(chan accepted)
	start := func(previous map[int]localEntry) {
		for port, entry := range s.entries {
			if previous[port].Listener == nil {
				wg.Go(func() { accept(ctx, port, entry.Listener, arrivals) })
			}
			log.Printf("%s · 已监听 %s", routeLabel(entry.family), entry.Addr())
		}
		for port, entry := range previous {
			if s.entries[port].Listener == nil {
				entry.Close()
			}
		}
	}
	start(nil)
	s.result("轻渡已启动")
	slots := make(chan struct{}, 128)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-reload:
			previous, active := s.entries, s.bridge
			if err := s.apply(); err != nil {
				s.result("重载失败，继续使用原配置 · " + err.Error())
			} else if active == s.bridge {
				s.result("配置已生效，无需重载")
			} else {
				start(previous)
				timer.Reset(s.bridge.interval)
				s.result("已重载配置，新连接使用新设置")
			}
		case <-timer.C:
			b := s.bridge
			b.mu.Lock()
			active := len(b.sessions) > 0
			b.mu.Unlock()
			if active {
				wg.Go(func() { b.targets(ctx, true) })
			}
		case event := <-arrivals:
			entry := s.entries[event.port]
			if entry.Listener != event.listener {
				if event.conn != nil {
					event.conn.Close()
				}
				continue
			}
			if event.err != nil {
				return event.err
			}
			// An established session keeps its bridge until it finishes. The
			// connection budget is shared across old and new configurations.
			b := s.bridge
			select {
			case slots <- struct{}{}:
				wg.Go(func() {
					defer func() { <-slots }()
					b.forward(ctx, event.conn, entry.family)
				})
			default:
				event.conn.Close()
			}
		}
	}
}

func run() error {
	s := server{defaults: options{port: 8443, listen: 18080, interval: time.Minute}}
	s.defaults.register(flag.CommandLine)
	flag.StringVar(&s.configPath, "config", "", "手机配置文件，发送 SIGHUP 重新读取")
	flag.StringVar(&s.statusPath, "status-file", "", "启动及重载结果文件")
	check := flag.Bool("check", false, "查询 AAAA 和 TXT 并显示脱敏结果后退出")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("请使用 -config 或 -host 指定配置")
	}
	if *check {
		o, err := s.defaults.load(s.configPath)
		if err != nil {
			return err
		}
		b, err := o.newBridge()
		if err != nil {
			return err
		}
		e := b.lookup(context.Background())
		if len(e.v6) == 0 && !e.v4.IsValid() {
			return errors.New(e.summary())
		}
		log.Print(e.summary())
		return nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	if err := s.apply(); err != nil {
		s.result("启动失败 · " + err.Error())
		return err
	}
	return s.serve(ctx, reload)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
