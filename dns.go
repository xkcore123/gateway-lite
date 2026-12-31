package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"qingdu/internal/wanprobe"
)

var apiClient = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// A dual-stack IP echo service returns the address of the connection it receives.
// Keep the pools separate so a request cannot reuse a socket of the other family.
func lookupClient(network string) *http.Client {
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	return &http.Client{
		Timeout: apiClient.Timeout, CheckRedirect: apiClient.CheckRedirect,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, address)
			},
			IdleConnTimeout: 30 * time.Second, MaxIdleConns: 2,
		},
	}
}

var lookupClients = map[string]*http.Client{"https4": lookupClient("tcp4"), "https6": lookupClient("tcp6")}

func readSecret(name string) (string, error) {
	if !identifier.MatchString(name) {
		return "", errors.New("凭据名无效")
	}
	f, err := os.OpenFile(secretsDir+"/"+name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("无法打开凭据文件")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return "", errors.New("凭据须为仅属主可读的小文件")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 || strings.TrimSpace(string(b)) == "" {
		return "", errors.New("凭据为空")
	}
	return strings.TrimSpace(string(b)), nil
}
func fetch(req *http.Request, limit int64) ([]byte, error) {
	return fetchWith(apiClient, req, limit)
}
func fetchWith(client *http.Client, req *http.Request, limit int64) ([]byte, error) {
	req.Header.Set("User-Agent", "Qingdu/"+version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("连接失败")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("API 响应异常")
	}
	return b, nil
}

type cf struct {
	client      *http.Client
	zone, token string
	email       string
	recordID    string
	ttl         int
	proxied     string
}

func cloudflare(ctx context.Context, s section) (cf, error) {
	raw, err := readSecret(s["secret"])
	if err != nil {
		return cf{}, err
	}
	client, err := s.outboundClient()
	if err != nil {
		return cf{}, err
	}
	api := cf{client: client, zone: s["zone"], token: raw, ttl: s.number("ttl", 0), proxied: s["proxied"], recordID: strings.ToLower(s["record_id"])}
	if email, key, ok := strings.Cut(raw, ":"); ok {
		if !validMailbox(email) || key == "" || strings.ContainsAny(key, " \t\r\n:") {
			return cf{}, errors.New("Cloudflare 凭据请使用 API Token 或 账号邮箱:Global API Key")
		}
		api.email, api.token = email, key
	}
	if strings.ContainsAny(api.token, " \t\r\n") {
		return cf{}, errors.New("Cloudflare 凭据请使用单行内容")
	}
	if api.zone == "" {
		api.zone, err = api.findZone(ctx, strings.Fields(s["host"]))
	}
	return api, err
}

type record struct {
	ID, Content, Name, Type, Comment string
	TTL                              int
	Proxied                          bool
}

func (c cf) call(ctx context.Context, method, path string, payload any, result any) error {
	return c.request(ctx, method, "/zones/"+c.zone+"/dns_records"+path, payload, result)
}

func (c cf) request(ctx context.Context, method, path string, payload any, result any) error {
	var data []byte
	if payload != nil {
		data, _ = json.Marshal(payload)
	}
	endpoint := "https://api.cloudflare.com/client/v4" + path
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(data))
	if err != nil {
		return errors.New("DNS 请求无效")
	}
	if c.email != "" {
		req.Header.Set("X-Auth-Email", c.email)
		req.Header.Set("X-Auth-Key", c.token)
	} else {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Content-Type", "application/json")
	client := c.client
	if client == nil {
		client = apiClient
	}
	data, err = fetchWith(client, req, 256<<10)
	if err != nil {
		return err
	}
	var reply struct {
		Success bool
		Result  json.RawMessage
	}
	if json.Unmarshal(data, &reply) != nil || !reply.Success {
		return errors.New("Cloudflare 请求失败")
	}
	if result != nil && json.Unmarshal(reply.Result, result) != nil {
		return errors.New("Cloudflare 结果异常")
	}
	return nil
}

func (c cf) findZone(ctx context.Context, names []string) (string, error) {
	if len(names) == 0 {
		return "", errors.New("Cloudflare 缺少待更新的域名")
	}
	known := make(map[string]string)
	zone := ""
	for _, raw := range names {
		name := strings.TrimPrefix(raw, "*.")
		for {
			_, parent, ok := strings.Cut(name, ".")
			if !ok {
				return "", errors.New("Cloudflare 找不到域名所属区域，请核对域名及 Zone Read 权限")
			}
			id, cached := known[name]
			if !cached && hostname(name) {
				var rows []struct{ ID, Name string }
				query := "?per_page=5&name=" + url.QueryEscape(name)
				if err := c.request(ctx, "GET", "/zones"+query, nil, &rows); err != nil {
					return "", fmt.Errorf("Cloudflare 自动查找区域失败，请核对 Zone Read 权限 · %w", err)
				}
				switch {
				case len(rows) == 1 && rows[0].Name == name && zoneID.MatchString(rows[0].ID):
					id = rows[0].ID
				case len(rows) != 0:
					return "", errors.New("Cloudflare 区域结果不唯一或不匹配")
				}
				known[name] = id
			}
			if id != "" {
				if zone != "" && zone != id {
					return "", errors.New("Cloudflare DNS 验证要求本规则的域名属于同一区域")
				}
				zone = id
				break
			}
			name = parent
		}
	}
	return zone, nil
}
func (c cf) update(ctx context.Context, host string, a netip.Addr) error {
	kind := "A"
	if a.Is6() {
		kind = "AAAA"
	}
	return c.upsert(ctx, host, kind, a.String())
}

func (c cf) upsert(ctx context.Context, host, kind, content string) error {
	var records []record
	if c.recordID != "" {
		var item record
		if err := c.call(ctx, "GET", "/"+c.recordID, nil, &item); err != nil {
			return err
		}
		if item.ID != c.recordID || !strings.EqualFold(item.Name, host) || item.Type != kind {
			return errors.New("Cloudflare 记录 ID 与域名或类型不匹配，已跳过")
		}
		records = []record{item}
	} else if err := c.call(ctx, "GET", "?type="+kind+"&name="+url.QueryEscape(host), nil, &records); err != nil {
		return err
	}
	switch len(records) {
	case 0:
		payload := map[string]any{"type": kind, "name": host, "content": content, "ttl": max(c.ttl, 1)}
		if kind != "TXT" {
			payload["proxied"] = c.proxied == "1"
		}
		return c.call(ctx, "POST", "", payload, nil)
	case 1:
		old := records[0].Content
		if kind == "TXT" {
			// Only replace a single endpoint record of the same protocol, never SPF or verification TXT.
			if unquoted, err := strconv.Unquote(old); err == nil {
				old = unquoted
			}
			proto, endpoint, ok := strings.Cut(old, "://")
			addr, err := netip.ParseAddrPort(endpoint)
			if !ok || err != nil || addr.Port() == 0 || !strings.HasPrefix(content, "\""+proto+"://") {
				return errors.New("同名 TXT 已用于其他内容，请使用独立的映射记录名")
			}
			old = strconv.Quote(old)
		}
		// An omitted option preserves the provider's existing setting. Cloudflare
		// forces automatic TTL on proxied records, including when enabling proxying.
		changes := make(map[string]any)
		if old != content {
			changes["content"] = content
		}
		ttl := c.ttl
		if kind != "TXT" && c.proxied != "" && records[0].Proxied != (c.proxied == "1") {
			changes["proxied"] = c.proxied == "1"
			if c.proxied == "1" {
				ttl = 1
			}
		}
		if ttl > 1 && records[0].Proxied && c.proxied != "0" {
			return errors.New("当前记录已开启 Cloudflare 代理，请设为自动 TTL 或关闭代理")
		}
		if ttl != 0 && ttl != records[0].TTL {
			changes["ttl"] = ttl
		}
		if len(changes) == 0 {
			return nil
		}
		if records[0].ID == "" {
			return errors.New("Cloudflare 记录缺少编号")
		}
		return c.call(ctx, "PATCH", "/"+url.PathEscape(records[0].ID), changes, nil)
	default:
		return errors.New("同名同类型记录不唯一，已跳过")
	}
}
func dyndnsURL(s section, addr netip.Addr) (string, error) {
	endpoint := s["endpoint"]
	switch s["provider"] {
	case "pubyun":
		endpoint = "https://members.pubyun.com/dyndns/update"
	case "noip":
		endpoint = "https://dynupdate.no-ip.com/nic/update"
	case "dynu":
		endpoint = "https://api.dynu.com/nic/update"
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", errors.New("DynDNS2 URL 无效")
	}
	q := u.Query()
	q.Set("hostname", s["host"])
	q.Set("myip", addr.String())
	if s["provider"] == "dynu" {
		q.Set("myipv6", "no")
		if addr.Is6() {
			q.Set("myip", "no")
			q.Set("myipv6", addr.String())
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func dyndns(ctx context.Context, s section, addr netip.Addr) error {
	password, err := readSecret(s["secret"])
	if err != nil {
		return err
	}
	endpoint, err := dyndnsURL(s, addr)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return errors.New("DynDNS2 请求无效")
	}
	req.SetBasicAuth(s["user"], password)
	client, err := s.outboundClient()
	if err != nil {
		return err
	}
	data, err := fetchWith(client, req, 4096)
	if err != nil {
		return err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 || (fields[0] != "good" && fields[0] != "nochg") {
		return errors.New("DynDNS2 更新失败")
	}
	return nil
}

func (data interfaceStatus) publicIPv6() netip.Addr {
	if a := selectAddress(data.localIPv6(), true); globalIPv6.Contains(a) {
		return a
	}
	return netip.Addr{}
}

type addressFilter struct {
	index   int
	pattern *regexp.Regexp
	choice  string
}

func parseAddressFilter(raw string) (addressFilter, error) {
	switch raw {
	case "@unique", "@min", "@max", "@online":
		return addressFilter{choice: raw}, nil
	}
	if raw == "" || len(raw) > 128 || strings.ContainsAny(raw, " \t\r\n") {
		return addressFilter{}, errors.New("网卡地址筛选须为 1 至 128 字节，不含空白")
	}
	if strings.Trim(raw, "0123456789") == "" {
		n, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || n == 0 {
			return addressFilter{}, errors.New("网卡地址序号须为 1 至 65535")
		}
		return addressFilter{index: int(n)}, nil
	}
	// Lucky's ^prefix and *suffix shortcuts match literal address fragments.
	if raw[0] == '*' || raw[0] == '^' {
		part := raw[1:]
		literal := strings.Trim(part, "0123456789abcdefABCDEF:.") == ""
		if part == "" || (raw[0] == '*' && !literal) {
			return addressFilter{}, errors.New("请填写网卡地址前缀或后缀")
		}
		if raw[0] == '*' {
			raw = regexp.QuoteMeta(part) + "$"
		} else if literal {
			raw = "^" + regexp.QuoteMeta(part)
		}
	}
	pattern, err := regexp.Compile("(?i)" + raw)
	if err != nil {
		return addressFilter{}, errors.New("网卡地址正则表达式无效")
	}
	return addressFilter{pattern: pattern}, nil
}

func (filter addressFilter) selectIP(data interfaceStatus, v6 bool) addressResult {
	list := data.V4
	if v6 {
		list = data.localIPv6()
	}
	seen := make(map[netip.Addr]bool)
	var chosen netip.Addr
	for _, item := range list {
		a, err := netip.ParseAddr(item.Address)
		if err != nil || !item.current() || a.Is6() != v6 || !wanprobe.PublicAddr(a) || seen[a] {
			continue
		}
		seen[a] = true
		if filter.choice != "" {
			if filter.choice == "@unique" && chosen.IsValid() {
				return addressResult{err: errors.New("网卡存在多个有效公网地址，已暂停更新")}
			}
			if !chosen.IsValid() || filter.choice == "@min" && a.Less(chosen) || filter.choice == "@max" && chosen.Less(a) {
				chosen = a
			}
			continue
		}
		if filter.index == len(seen) || (filter.pattern != nil && filter.pattern.MatchString(a.String())) {
			return addressResult{addr: a}
		}
	}
	if chosen.IsValid() {
		return addressResult{addr: chosen}
	}
	return addressResult{err: fmt.Errorf("网卡地址筛选未命中，当前有 %d 个有效公网地址", len(seen))}
}

// odhcpd reports IA_NA addresses separately from delegated prefixes. A lease
// can have addresses from both the old and new LAN prefixes during renumbering.
type dhcpv6Leases struct {
	Device map[string]struct {
		Leases []struct {
			DUID      string
			Flags     []string
			Valid     int64
			Addresses []struct {
				Address   string
				Preferred int64 `json:"preferred-lifetime"`
				Valid     int64 `json:"valid-lifetime"`
			} `json:"ipv6-addr"`
		}
	}
}

func (leases *dhcpv6Leases) address(lan interfaceStatus, duid string) addressResult {
	duid = strings.ReplaceAll(duid, ":", "")
	var selected netip.Addr
	for _, lease := range leases.Device[lan.Device].Leases {
		if lease.Valid == 0 || !slices.Contains(lease.Flags, "bound") || !strings.EqualFold(strings.ReplaceAll(lease.DUID, ":", ""), duid) {
			continue
		}
		for _, a := range lease.Addresses {
			addr, err := netip.ParseAddr(a.Address)
			if err == nil && a.Preferred != 0 && a.Valid != 0 && globalIPv6.Contains(addr) && addr.Zone() == "" {
				if selected.IsValid() && addr != selected {
					return addressResult{err: errors.New("同一 DUID 有多个有效 IPv6 地址，请改选固定后缀或脚本")}
				}
				selected = addr
			}
		}
	}
	return addressResult{addr: selected}
}

func scriptAddress(ctx context.Context, dir, name string, ipv6 bool) (netip.Addr, error) {
	run, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd, err := scriptCommand(run, dir, name)
	if err != nil {
		return netip.Addr{}, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return netip.Addr{}, errors.New("无法启动取址脚本")
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, 257))
	if readErr != nil || len(data) > 256 {
		cancel()
	}
	err = cmd.Wait()
	if errors.Is(run.Err(), context.DeadlineExceeded) {
		return netip.Addr{}, errors.New("取址脚本执行超时")
	}
	if err != nil || readErr != nil || run.Err() != nil {
		return netip.Addr{}, errors.New("取址脚本失败或输出超过 256 字节")
	}
	a, err := netip.ParseAddr(strings.TrimSpace(string(data)))
	if err != nil || a.Is6() != ipv6 || !wanprobe.PublicAddr(a) {
		return netip.Addr{}, errors.New("取址脚本须输出一个对应地址族的公网 IP")
	}
	return a, nil
}

func (batch *updateBatch) networkInterface(ctx context.Context, name string) interfaceStatus {
	if data, ok := batch.interfaces[name]; ok {
		return data
	}
	if batch.interfaces == nil {
		batch.interfaces = make(map[string]interfaceStatus)
	}
	data := readInterface(ctx, name)
	batch.interfaces[name] = data
	return data
}

func (g *gateway) address(ctx context.Context, s section, batch *updateBatch) netip.Addr {
	switch s["source"] {
	case "wan":
		return batch.networkInterface(ctx, g.config.wan).uplink(false).addr
	case "wan6":
		return batch.networkInterface(ctx, g.config.wan6).uplink(true).addr
	case "interface4":
		data := batch.networkInterface(ctx, s["lookup"])
		for _, item := range data.V4 {
			if a := selectAddress([]interfaceAddress{item}, false); wanprobe.PublicAddr(a) {
				return a
			}
		}
		return data.uplink(false).addr
	case "interface6":
		return batch.networkInterface(ctx, s["lookup"]).publicIPv6()
	case "host6":
		return batch.networkInterface(ctx, s["lookup"]).hostIPv6(s["target"])
	case "https4", "https6":
		// Retain the single-source timeout budget for the entire fallback list.
		urls := strings.Fields(s["lookup"])
		deadline := time.Now().Add(15 * time.Second)
		var rejected netip.Addr
		for i, raw := range urls {
			if ctx.Err() != nil {
				break
			}
			req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
			if err != nil {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(urls)-i))
			data, err := fetchWith(lookupClients[s["source"]], req.WithContext(attempt), 256)
			cancel()
			if err != nil {
				continue
			}
			a, err := netip.ParseAddr(strings.TrimSpace(string(data)))
			if err != nil || a.Is6() != (s["source"] == "https6") {
				continue
			}
			if wanprobe.PublicAddr(a) {
				return a
			}
			rejected = a
		}
		return rejected
	}
	return netip.Addr{}
}

type addressSource struct{ source, lookup, target string }
type addressResult struct {
	addr netip.Addr
	err  error
}

// An echo must return the actual candidate, including after upstream NAT.
func onlineAddress(parent context.Context, data interfaceStatus, v6 bool, endpoint string) addressResult {
	list, network := data.V4, "tcp4"
	if v6 {
		list, network = data.localIPv6(), "tcp6"
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	seen := make(map[netip.Addr]bool)
	for _, item := range list {
		if len(seen) == 5 || ctx.Err() != nil {
			break
		}
		addr, err := netip.ParseAddr(item.Address)
		if err != nil || !item.current() || !wanprobe.PublicAddr(addr) || addr.Is6() != v6 || seen[addr] {
			continue
		}
		seen[addr] = true
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: addr.AsSlice()}}
		transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, host string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, host)
		}}
		client := &http.Client{Timeout: 2 * time.Second, Transport: transport, CheckRedirect: apiClient.CheckRedirect}
		req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
		if err != nil {
			break
		}
		body, err := fetchWith(client, req, 256)
		if err == nil {
			echo, err := netip.ParseAddr(strings.TrimSpace(string(body)))
			if err == nil && echo == addr {
				return addressResult{addr: addr}
			}
		}
	}
	return addressResult{err: errors.New("联网检测未确认可用公网地址，已暂停更新")}
}

func validHostMAC(raw string) bool {
	mac, err := net.ParseMAC(raw)
	return err == nil && len(mac) == 6 && mac[0]&1 == 0 && strings.EqualFold(raw, mac.String()) && raw != "00:00:00:00:00:00"
}

// Limit the snapshot to neighbors on the chosen LAN's current /64s. Never
// synthesize an address from a MAC or guess between privacy addresses.
func lanNeighbors(data interfaceStatus, snapshot string) map[string]addressResult {
	prefixes := make(map[netip.Prefix]bool)
	local := make(map[netip.Addr]bool)
	for _, item := range data.localIPv6() {
		addr, err := netip.ParseAddr(item.Address)
		if err != nil || !globalIPv6.Contains(addr) {
			continue
		}
		local[addr] = true
		if item.current() && item.Mask > 0 && item.Mask <= 64 {
			prefixes[netip.PrefixFrom(addr, 64).Masked()] = true
		}
	}
	byMAC := make(map[string]addressResult)
	for line := range strings.SplitSeq(snapshot, "\n") {
		parts := strings.Fields(line)
		index := slices.Index(parts, "lladdr")
		if index < 1 || index+2 >= len(parts) || !validHostMAC(parts[index+1]) {
			continue
		}
		switch parts[len(parts)-1] {
		case "REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT":
		default:
			continue
		}
		addr, err := netip.ParseAddr(parts[0])
		if err != nil || !addr.Is6() || !wanprobe.PublicAddr(addr) || local[addr] || !prefixes[netip.PrefixFrom(addr, 64).Masked()] {
			continue
		}
		mac := strings.ToLower(parts[index+1])
		old := byMAC[mac]
		if old.err != nil || old.addr.IsValid() && old.addr != addr {
			byMAC[mac] = addressResult{err: errors.New("该设备在当前网络有多个公网 IPv6，请改选固定后缀并指定服务地址")}
		} else {
			byMAC[mac] = addressResult{addr: addr}
		}
	}
	return byMAC
}

func (batch *updateBatch) neighborAddress(ctx context.Context, lan interfaceStatus, mac string) addressResult {
	if !deviceName.MatchString(lan.Device) {
		return addressResult{err: errors.New("等待内网接口就绪")}
	}
	if batch.neighbors == nil {
		batch.neighbors = make(map[string]map[string]addressResult)
	}
	rows, ok := batch.neighbors[lan.Device]
	if !ok {
		query, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		raw, err := exec.CommandContext(query, "ip", "-6", "neigh", "show", "dev", lan.Device).Output()
		if err == nil {
			rows = lanNeighbors(lan, string(raw))
		}
		batch.neighbors[lan.Device] = rows
	}
	if rows == nil {
		return addressResult{err: errors.New("读取 IPv6 邻居表失败，请检查 ip -6 neigh")}
	}
	if result, found := rows[strings.ToLower(mac)]; found {
		return result
	}
	return addressResult{err: errors.New("等待该 MAC 在当前内网前缀下出现公网 IPv6 邻居")}
}

// Cache one pass only. Include the LAN device selector or verification URL.
func (g *gateway) lookupAddress(ctx context.Context, s section, batch *updateBatch) addressResult {
	key := addressSource{source: s["source"], lookup: s["lookup"]}
	switch key.source {
	case "interface4", "interface6":
		key.target = s["online_url"]
	case "host6", "odhcpd6", "mac6":
		if s["source"] == "odhcpd6" && s["lease_file"] != "" {
			key.target = s["lease_file"] + "/" + s["target"]
		} else {
			key.target = s["target"]
		}
	case "script4", "script6":
		key.lookup = s["script"]
	}
	if result, ok := batch.addresses[key]; ok {
		return result
	}
	var result addressResult
	switch key.source {
	case "interface4", "interface6":
		if name, match, ok := strings.Cut(key.lookup, " | "); ok {
			data := batch.networkInterface(ctx, name)
			if match == "@online" {
				result = onlineAddress(ctx, data, key.source == "interface6", key.target)
			} else {
				result = g.config.filters[match].selectIP(data, key.source == "interface6")
			}
		} else {
			result.addr = g.address(ctx, s, batch)
		}
	case "mac6":
		result = batch.neighborAddress(ctx, batch.networkInterface(ctx, key.lookup), key.target)
	case "odhcpd6":
		if file := s["lease_file"]; file != "" {
			input, err := os.Open("/etc/qingdu/leases/" + file)
			if err != nil {
				return addressResult{err: errors.New("无法读取租约文件")}
			}
			defer input.Close()
			result = leaseAddress(io.LimitReader(input, 1<<20+1), batch.networkInterface(ctx, s["lookup"]), s["target"])
			break
		}
		if batch.leases == nil {
			var leases dhcpv6Leases
			if err := ubus(ctx, "dhcp", "ipv6leases", "{}", &leases); err != nil {
				leases = dhcpv6Leases{}
			}
			batch.leases = &leases
		}
		result = batch.leases.address(batch.networkInterface(ctx, key.lookup), key.target)
	case "script4", "script6":
		result.addr, result.err = scriptAddress(ctx, "/etc/qingdu/lookup", key.lookup, key.source == "script6")
	default:
		result.addr = g.address(ctx, s, batch)
	}
	if batch.addresses == nil {
		batch.addresses = make(map[addressSource]addressResult)
	}
	batch.addresses[key] = result
	return result
}

// Relate existing DDNS records to matching LAN allowances once per reload.
// A bare interface address and a host on that interface are different keys.
func (g *gateway) bindDNSForwards() {
	type key struct {
		lookup string
		suffix netip.Addr
	}
	byTarget := make(map[key][]string)
	for _, rule := range g.config.all {
		if rule[".type"] != "forward" || rule["family"] != ipv6 || rule["lookup"] == "" {
			continue
		}
		k := key{lookup: rule["lookup"]}
		if rule.direct6() {
			k.suffix = netip.MustParseAddr(rule["target"])
		}
		byTarget[k] = append(byTarget[k], rule.id())
	}
	if len(byTarget) == 0 {
		return
	}
	for _, s := range g.config.all {
		if s[".type"] != "ddns" || (s["source"] != "host6" && s["source"] != "interface6") {
			continue
		}
		if s["multi"] == "1" {
			continue
		}
		name, _, _ := strings.Cut(s["lookup"], " | ")
		k := key{lookup: name}
		if s["source"] == "host6" {
			k.suffix = netip.MustParseAddr(strings.TrimPrefix(strings.ToLower(s["target"]), "fe80"))
		}
		if matches := byTarget[k]; len(matches) > 0 {
			if g.dnsForwards == nil {
				g.dnsForwards = make(map[string][]string)
			}
			g.dnsForwards[s.id()] = matches
		}
	}
}

// A forward target becomes visible only after its fw4 transaction succeeds.
// A direct IPv6 rule can belong to the IPv4 group when its port follows STUN.
func (g *gateway) dnsEndpoint(s section) netip.AddrPort {
	var names []string
	switch s["source"] {
	case "stun", "stun_txt":
		return g.mapping(s["mapping"])
	case "forward6":
		names = []string{s["mapping"]}
	case "host6", "interface6":
		names = g.dnsForwards[s.id()]
	}
	for _, name := range names {
		group := g.routes[g.config.routeFamily(g.config.byName[name])]
		group.mu.RLock()
		endpoint := group.forwardTargets[name]
		group.mu.RUnlock()
		if endpoint.IsValid() {
			return endpoint
		}
	}
	return netip.AddrPort{}
}

func (g *gateway) dnsValue(ctx context.Context, s section, addr netip.AddrPort, batch *updateBatch) (netip.AddrPort, string, error) {
	if s["multi"] == "1" {
		name, match, _ := strings.Cut(s["lookup"], " | ")
		return publicSet(batch.networkInterface(ctx, name), s["source"] == "interface6", g.config.filters[match])
	}
	if s["source"] == "static" {
		return netip.AddrPort{}, s["content"], nil
	}
	switch s["source"] {
	case "stun", "stun_txt":
		if addr.Port() == 0 {
			return netip.AddrPort{}, "", errors.New("等待 STUN 映射")
		}
	case "forward6":
		if !addr.Addr().Is6() {
			return netip.AddrPort{}, "", errors.New("等待 IPv6 放行规则生效")
		}
	default:
		result := g.lookupAddress(ctx, s, batch)
		if result.err != nil {
			return netip.AddrPort{}, "", result.err
		}
		if len(g.dnsForwards[s.id()]) > 0 && (!addr.IsValid() || result.addr != addr.Addr()) {
			return netip.AddrPort{}, "", errors.New("等待 fw4 放行当前 IPv6 地址")
		}
		addr = netip.AddrPortFrom(result.addr, 0)
	}
	if !addr.IsValid() {
		return netip.AddrPort{}, "", errors.New("等待有效地址")
	}
	if !wanprobe.PublicAddr(addr.Addr()) {
		scope := addressScope(addr.Addr())
		if scope == "" {
			scope = "保留或非公网地址"
		}
		return netip.AddrPort{}, "", errors.New(scope + "，已暂停公网 DNS 更新")
	}
	if s["source"] == "stun_txt" {
		return addr, g.config.byName[s["mapping"]]["proto"] + "://" + addr.String(), nil
	}
	return netip.AddrPortFrom(addr.Addr(), 0), addr.Addr().String(), nil
}

func (batch *updateBatch) dnsDrift(ctx context.Context, host string, addr netip.Addr) bool {
	network := "ip4"
	if addr.Is6() {
		network = "ip6"
	}
	key := network + "/" + host
	if batch.resolved == nil {
		batch.resolved = make(map[string][]netip.Addr)
	}
	addresses, ok := batch.resolved[key]
	if !ok {
		query, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(query, network, host+".")
		var dnsErr *net.DNSError
		if err == nil || errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			addresses = append([]netip.Addr{}, ips...)
		}
		batch.resolved[key] = addresses
	}
	// A timeout cannot establish drift. Normal forced checks still run.
	return addresses != nil && !slices.Contains(addresses, addr)
}

func (g *gateway) updateDNS(ctx context.Context, s section, endpoint netip.AddrPort, batch *updateBatch) (err error) {
	if conflict := g.config.dnsConflicts[s.id()]; conflict != nil {
		return conflict
	}
	addr, value, err := g.dnsValue(ctx, s, endpoint, batch)
	if hooks := g.ruleHooks[s.id()]; len(hooks) != 0 {
		defer func() {
			event := ruleEvent{value: value}
			if err != nil {
				event = ruleEvent{failure: err.Error()}
			}
			for _, hook := range hooks {
				hook.publish(event)
			}
		}()
	}
	if err != nil {
		delete(g.published, s.id())
		return err
	}
	last := g.published[s.id()]
	changed := last.mapped != addr || last.at.IsZero() || s["multi"] == "1" && last.value != value
	if batch.forceDNS || changed || time.Since(last.at) >= time.Duration(s.number("force_interval", 86400))*time.Second ||
		s["compare_dns"] == "1" && batch.dnsDrift(ctx, s["host"], addr.Addr()) {
		// A failed forced refresh must retry even if the address did not change.
		delete(g.published, s.id())
		switch s["provider"] {
		case "cloudflare":
			api, loadErr := cloudflare(ctx, s)
			if loadErr != nil {
				return loadErr
			}
			if s["multi"] == "1" {
				err = api.reconcile(ctx, s, g.config.recordType(s), strings.Fields(value))
			} else if s["source"] == "static" {
				err = api.staticRecord(ctx, s)
			} else if s["source"] == "stun_txt" {
				err = api.upsert(ctx, s["host"], "TXT", strconv.Quote(value))
			} else {
				err = api.update(ctx, s["host"], addr.Addr())
			}
		case "freemyip", "dynv6", "desec", "godaddy":
			err = publishTokenDNS(ctx, s, g.config.recordType(s), value)
		case "script":
			err = updateByScript(ctx, s, g.config.recordType(s), value)
		case "dyndns", "noip", "dynu", "pubyun":
			err = dyndns(ctx, s, addr.Addr())
		case "callback":
			err = deliverWebhook(ctx, s, map[string]string{
				"{rule}": s.id(), "{host}": s["host"], "{type}": g.config.recordType(s), "{value}": value,
			})
		default:
			err = g.publishNative(ctx, s, g.config.recordType(s), value)
		}
		if err != nil {
			return err
		}
		g.published[s.id()] = observation{name: s.id(), mapped: addr, at: time.Now(), value: value}
		g.remember(s.id(), g.config.recordType(s)+" · "+value+" · 已同步")
	}
	g.note(s.id(), value+" · 已同步")
	return nil
}

// This optional integration follows the public port. The router's local STUN
// socket remains fixed even when qBittorrent changes its listening port.
func (g *gateway) updateQB(ctx context.Context, s section, mapped netip.AddrPort) error {
	if !mapped.IsValid() {
		delete(g.qbPending, s.id())
		delete(g.published, s.id())
		g.note(s.id(), "")
		return nil
	}
	last := g.published[s.id()]
	if last.mapped.Port() != mapped.Port() || time.Since(last.at) >= time.Hour {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		form := url.Values{"json": {fmt.Sprintf(`{"listen_port":%d}`, mapped.Port())}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s["endpoint"], strings.NewReader(form.Encode()))
		if err != nil {
			return errors.New("qBittorrent 地址无效")
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		client := apiClient
		if s["qb_secret"] != "" {
			value, err := readSecret(s["qb_secret"])
			if err != nil {
				return err
			}
			client, err = qbLogin(ctx, req.URL, value)
			if err != nil {
				return err
			}
			defer qbLogout(ctx, client, req.URL)
			req.Header.Set("Origin", req.URL.Scheme+"://"+req.URL.Host)
		}
		// A failed read retries without repeating the write. Discard the
		// previous success in case the mapping changes back during a retry.
		delete(g.published, s.id())
		if g.qbPending[s.id()] != mapped.Port() {
			delete(g.qbPending, s.id())
			response, err := fetchWith(client, req, 4096)
			if err != nil {
				return fmt.Errorf("qBittorrent 请求失败 · %w", err)
			}
			switch strings.TrimSpace(string(response)) {
			case "", "Ok.", "OK":
			default:
				return errors.New("qBittorrent 响应异常，请检查接口地址和访问权限")
			}
			if g.qbPending == nil {
				g.qbPending = make(map[string]uint16)
			}
			g.qbPending[s.id()] = mapped.Port()
		}
		port, err := qbListenPort(ctx, client, req.URL)
		if err != nil {
			return err
		}
		delete(g.qbPending, s.id())
		if port != mapped.Port() {
			return errors.New("qBittorrent 回读监听端口与映射不一致")
		}
		g.published[s.id()] = observation{name: s.id(), mapped: mapped, at: time.Now()}
	}
	g.note(s.id(), fmt.Sprintf("qBittorrent 监听端口已核对 · %d", mapped.Port()))
	return nil
}

func qbListenPort(ctx context.Context, client *http.Client, endpoint *url.URL) (uint16, error) {
	u := *endpoint
	u.Path = strings.TrimSuffix(u.Path, "setPreferences") + "preferences"
	u.RawPath = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, errors.New("qBittorrent 回读地址无效")
	}
	req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	data, err := fetchWith(client, req, 1<<20)
	var prefs struct {
		Port uint16 `json:"listen_port"`
	}
	if err != nil || json.Unmarshal(data, &prefs) != nil || prefs.Port == 0 {
		return 0, errors.New("qBittorrent 监听端口回读失败，请检查 preferences 读取权限")
	}
	return prefs.Port, nil
}

func qbSessionRequest(ctx context.Context, endpoint *url.URL, action string, form url.Values) (*http.Request, error) {
	u := *endpoint
	u.Path = strings.TrimSuffix(u.Path, "app/setPreferences") + "auth/" + action
	u.RawPath = ""
	req, err := http.NewRequestWithContext(ctx, "POST", u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("qBittorrent 登录地址无效")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	return req, nil
}
func qbLogin(ctx context.Context, endpoint *url.URL, value string) (*http.Client, error) {
	user, pass, ok := strings.Cut(value, ":")
	if !ok || user == "" || pass == "" || strings.ContainsAny(value, "\r\n") {
		return nil, errors.New("qBittorrent 凭据请填 用户名:密码")
	}
	req, err := qbSessionRequest(ctx, endpoint, "login", url.Values{"username": {user}, "password": {pass}})
	if err != nil {
		return nil, err
	}
	client := *apiClient
	client.Jar, _ = cookiejar.New(nil)
	data, err := fetchWith(&client, req, 1024)
	if err != nil || strings.TrimSpace(string(data)) != "Ok." || len(client.Jar.Cookies(endpoint)) == 0 {
		return nil, errors.New("qBittorrent 登录失败")
	}
	return &client, nil
}
func qbLogout(ctx context.Context, client *http.Client, endpoint *url.URL) {
	req, err := qbSessionRequest(ctx, endpoint, "logout", nil)
	if err == nil {
		fetchWith(client, req, 1024)
	}
}

// Read dnsmasq's five-column lease export. Only use addresses from a live LAN prefix.
func leaseAddress(input io.Reader, lan interfaceStatus, duid string) addressResult {
	data, err := io.ReadAll(input)
	if err != nil || len(data) > 1<<20 {
		return addressResult{err: errors.New("租约文件读取失败或超过 1 MiB")}
	}
	duid = strings.ReplaceAll(duid, ":", "")
	var selected netip.Addr
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 5 || !strings.EqualFold(strings.ReplaceAll(fields[4], ":", ""), duid) {
			continue
		}
		expires, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || expires != 0 && expires <= time.Now().Unix() {
			continue
		}
		ip, err := netip.ParseAddr(fields[2])
		if err != nil || !ip.Is6() || !wanprobe.PublicAddr(ip) {
			continue
		}
		for _, row := range lan.localIPv6() {
			local, err := netip.ParseAddr(row.Address)
			if err != nil || !row.current() || row.Mask <= 0 || !netip.PrefixFrom(local, row.Mask).Contains(ip) {
				continue
			}
			if selected.IsValid() && selected != ip {
				return addressResult{err: errors.New("同一 DUID 有多个有效地址")}
			}
			selected = ip
		}
	}
	return addressResult{addr: selected}
}
