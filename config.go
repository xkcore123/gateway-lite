package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Each named UCI section is also the stable identifier used by the other modules.
type section map[string]string

func (s section) id() string { return s[".name"] }
func (s section) get(key, fallback string) string {
	if s[key] != "" {
		return s[key]
	}
	return fallback
}
func (s section) number(key string, fallback int) int {
	if s[key] == "" {
		return fallback
	}
	n, err := strconv.Atoi(s[key])
	if err != nil {
		return -1
	}
	return n
}
func (s section) invalid(reason string) error { return fmt.Errorf("%s · %s", s.id(), reason) }

func (s section) checkRange(key string, min, max int) error {
	if n := s.number(key, min); n < min || n > max {
		return fmt.Errorf("%s 须为 %d 至 %d 的整数", key, min, max)
	}
	return nil
}

// Bound the number of nft elements produced by a single forward rule.
func portRange(raw string) (int, int) {
	start, end, span := strings.Cut(raw, "-")
	first, err := strconv.ParseUint(start, 10, 16)
	if err != nil || first == 0 {
		return 0, 0
	}
	if !span {
		return int(first), int(first)
	}
	last, err := strconv.ParseUint(end, 10, 16)
	if err != nil || last <= first || last-first >= 256 {
		return 0, 0
	}
	return int(first), int(last)
}

func (s section) webChild() bool {
	return s[".type"] == "site" && s["mapping"] != ""
}

// Keep a single URL intact, including spaces in existing upstream paths.
func (s section) webTargets() ([]*url.URL, error) {
	parts := strings.Split(s["upstream"], " | ")
	if len(parts) > 1 && s["action"] != "proxy" {
		return nil, s.invalid("重定向只支持一个目标 URL")
	}
	targets := make([]*url.URL, 0, len(parts))
	for _, raw := range parts {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || !isWebURL(u) {
			return nil, s.invalid("目标 URL 无效")
		}
		targets = append(targets, u)
	}
	return targets, nil
}

func validateWebAction(s section) error {
	if s.webChild() && (s["cors_origins"] != "" || s["site_concurrency"] != "") {
		return s.invalid("跨域来源和并发上限仅可在主站设置")
	}
	if err := s.checkRange("site_concurrency", 1, 65535); err != nil {
		return s.invalid(err.Error())
	}
	if s["cors_origins"] != "" {
		origins := strings.Fields(s["cors_origins"])
		if len(origins) == 0 || len(origins) > 16 {
			return s.invalid("请填写 1 至 16 个跨域来源")
		}
		for _, raw := range origins {
			u, err := url.Parse(raw)
			if err != nil || !isWebURL(u) || raw != u.Scheme+"://"+u.Host || strings.ContainsAny(u.Host, "*%") {
				return s.invalid("跨域来源须为完整 HTTP(S) 来源，只含协议、主机和可选端口")
			}
			if u.Port() != "" {
				if p, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || p == 0 {
					return s.invalid("跨域来源端口无效")
				}
			}
		}
	}
	if err := s.checkSiteOptions(); err != nil {
		return s.invalid(err.Error())
	}
	if s["basic_secret"] != "" && !identifier.MatchString(s["basic_secret"]) {
		return s.invalid("Basic 认证凭据文件名无效")
	}
	switch s["action"] {
	case "proxy", "redirect":
		targets, err := s.webTargets()
		if err != nil || s["action"] == "redirect" {
			return err
		}
		if s["rewrite"] != "" && !validProxyPath(s["rewrite"]) {
			return s.invalid("请填写规范的改写路径，如 / 或 /v2")
		}
		if s["health_path"] != "" && (!validProxyPath(s["health_path"]) || len(targets) > 8) {
			return s.invalid("健康检查需要规范的绝对路径，最多支持 8 个上游")
		}
		if err := s.checkRange("header_timeout", 1, 300); err != nil {
			return s.invalid(err.Error())
		}
		if err := s.validateProxy(); err != nil {
			return s.invalid(err.Error())
		}
		if _, err := responseHeaders(s); err != nil {
			return err
		}
		_, err = proxyHeaders(s)
		return err
	case "text":
		if len(s["text"]) > 32768 {
			return s.invalid("自定义文本上限为 32 KiB")
		}
	case "static":
		if !identifier.MatchString(s["directory"]) {
			return s.invalid("网站目录名称无效")
		}
	default:
		return s.invalid("Web 类型无效")
	}
	return nil
}

// An IPv6 suffix identifies a routed LAN host, with no address or port translation.
func (s section) direct6() bool {
	return s[".type"] == "forward" && strings.HasPrefix(s["target"], "::")
}

// STUN still binds port locally. Source rewriting makes the service port
// the ingress port for the upstream lease, input rule and flow accounting.
func (s section) ingressPorts() (int, int) {
	if s["rewrite_source"] == "1" {
		return portRange(s["dest"])
	}
	return portRange(s["port"])
}

func (s section) webAccess() bool {
	return s[".type"] == "forward" && s["target"] == "web" && s.number("port", 0) == s.number("dest", 0)
}

// Only the backend port follows another binding. STUN always owns its public endpoint.
func (s section) followsPort() bool {
	return s["dest"] == "mapped" && s["mapping"] != ""
}

// Keep a linked pinhole in the same nft transaction as its STUN binding.
func (c *settings) routeFamily(s section) string {
	if s.direct6() && s["port"] == "mapped" {
		return c.byName[s["mapping"]].get("family", ipv4)
	}
	return s.get("family", ipv4)
}

func validHostSuffix(raw string) bool {
	if !strings.HasPrefix(raw, "::") || strings.Contains(raw, ".") || strings.Count(raw, ":") > 5 {
		return false
	}
	addr, err := netip.ParseAddr(raw)
	return err == nil && addr.Zone() == "" && !addr.Is4In6() && !addr.IsUnspecified() && !addr.IsLoopback()
}

func (c *settings) validateDirect6(s section) error {
	if s["family"] != ipv6 || s.get("nat46", "0") != "0" || !identifier.MatchString(s["lookup"]) || s["lookup"] == c.wan6 {
		return s.invalid("IPv6 后缀放行需关闭跨族转发并指定独立的内网逻辑接口")
	}
	if !validHostSuffix(s["target"]) {
		return s.invalid("请填写非零的 IPv6 主机后缀，如 ::42，最多四组十六进制数")
	}
	if s.get("dest", s["port"]) != s["port"] {
		return s.invalid("IPv6 后缀放行不改写端口，目标端口请留空或与入口一致")
	}
	if s["port"] == "mapped" {
		source := c.byName[s["mapping"]]
		if source[".type"] != "stun" || source["nat46"] == "1" || source.followsPort() {
			return s.invalid("请选择已启用、关闭跨族转发且未跟随其他端口的 STUN 规则")
		}
	} else if s["mapping"] != "" {
		return s.invalid("固定端口的 IPv6 后缀放行无需选择映射")
	}
	return nil
}

type settings struct {
	dnsConflicts      map[string]error
	persistentHistory bool
	windowOpen        map[string]bool
	windowRules       []section
	paused            map[string]bool
	stunFilters       map[string]*regexp.Regexp
	enabled           bool
	wan, wan6         string
	all               []section
	byName            map[string]section
	filters           map[string]addressFilter
}

const (
	ipv4 = "ipv4"
	ipv6 = "ipv6"
	dual = "dual"
)

type webEndpoint struct {
	family string
	port   int
}

// Existing sites listen on both families. Existing forwarding rules use IPv4.
func (s section) webEndpoints() []webEndpoint {
	port := s.number("port", 0)
	if family := s.get("family", dual); family != dual {
		return []webEndpoint{{family, port}}
	}
	return []webEndpoint{{ipv4, port}, {ipv6, port}}
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

func validTarget(raw, family string) bool {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	if family == ipv6 {
		return ip.Is6() && (ip.IsPrivate() || globalIPv6.Contains(ip))
	}
	return ip.Is4() && ip.IsPrivate()
}

func validSTUNServer(server, family string) bool {
	host, port, err := net.SplitHostPort(server)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Zone() == "" && !a.Is4In6() && a.Is6() == (family == ipv6) && a.IsGlobalUnicast()
	}
	return hostname(host) && !numericIPv4.MatchString(host) && !strings.HasPrefix(server, "[")
}

// qBittorrent accepts the listen port via this one Web API operation.
func qbEndpointKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !webURL(raw) || u.RawQuery != "" || u.ForceQuery || !strings.HasSuffix(u.Path, "/api/v2/app/setPreferences") {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ip.Is4In6() || (u.Scheme == "http" && !ip.IsPrivate() && !ip.IsLoopback()) {
			return ""
		}
		host = ip.String()
	} else if u.Scheme != "https" || !hostname(host) {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	} else {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return ""
		}
		port = strconv.Itoa(int(n))
	}
	return net.JoinHostPort(host, port) + u.Path
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9_]{1,48}$`)
var duidPattern = regexp.MustCompile(`(?i)^[a-f0-9]{2}(:?[a-f0-9]{2}){1,129}$`)
var numericIPv4 = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){3}$`)
var deviceName = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)
var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var zoneID = regexp.MustCompile(`^[a-fA-F0-9]{32}$`)

func hostname(h string) bool {
	if len(h) > 253 || h == "" {
		return false
	}
	for _, part := range strings.Split(h, ".") {
		if !dnsLabel.MatchString(part) {
			return false
		}
	}
	return true
}
func webURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && isWebURL(u)
}

func isWebURL(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}
func ubus(ctx context.Context, object, method, args string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "ubus", "-S", "call", object, method, args).Output()
	if err != nil {
		return fmt.Errorf("ubus %s %s: %w", object, method, err)
	}
	return json.Unmarshal(data, out)
}

// LuCI writers can check WAN port overlaps without read access to all of firewall.
func wanRedirects() ([]map[string]any, error) {
	var uci struct{ Values map[string]map[string]any }
	if err := ubus(context.Background(), "uci", "get", `{"config":"firewall","type":"redirect"}`, &uci); err != nil {
		return nil, err
	}
	rows := make([]map[string]any, 0, len(uci.Values))
	for name, rule := range uci.Values {
		if rule["src"] != "wan" {
			continue
		}
		row := map[string]any{".name": name}
		for _, key := range []string{"name", "enabled", "target", "proto", "family", "src_dport"} {
			if v, ok := rule[key]; ok {
				row[key] = v
			}
		}
		if ip, ok := rule["dest_ip"].(string); ok && row["family"] == nil && net.ParseIP(ip) != nil {
			row["family"] = ipv4
			if strings.Contains(ip, ":") {
				row["family"] = ipv6
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func loadSettings(check bool) (*settings, error) {
	var uci struct{ Values map[string]map[string]any }
	const query = `{"config":"qingdu"}`
	ctx := context.Background()
	err := ubus(ctx, "uci", "get", query, &uci)
	// rpcd can briefly unregister UCI during an APK upgrade. Retry the read
	// once the object returns, only for UBUS_STATUS_NOT_FOUND.
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 4 {
		if exec.Command("ubus", "-t", "5", "wait_for", "uci").Run() == nil {
			err = ubus(ctx, "uci", "get", query, &uci)
		}
	}
	if err != nil {
		return nil, err
	}
	var sections []section
	for name, values := range uci.Values {
		s := section{".name": name}
		for k, v := range values {
			if value, ok := v.(string); ok {
				s[k] = value
			}
		}
		// Validate the configuration that would run even when the master switch is off.
		if check && name == "main" && s[".type"] == "global" {
			s["enabled"] = "1"
		}
		sections = append(sections, s)
	}
	return parseConfig(sections, check)
}

func parseSettings(sections []section) (*settings, error) {
	return parseConfig(sections, true)
}

func parseConfig(sections []section, strict bool) (*settings, error) {
	c := &settings{byName: make(map[string]section)}
	var main section
	for _, s := range sections {
		if s[".type"] == "global" && s.id() == "main" {
			main = s
			continue
		}
		if s["enabled"] != "1" {
			continue
		}
		if !identifier.MatchString(s.id()) || s.id() == "firewall" || c.byName[s.id()] != nil {
			return nil, errors.New("规则名称重复或无效")
		}
		// Share the input_wan path and DDNS references with legacy web entries.
		if s[".type"] == "web_access" {
			s = maps.Clone(s)
			s[".type"], s["proto"], s["target"], s["dest"] = "forward", "tcp", "web", s["port"]
		}
		c.byName[s.id()] = s
		c.all = append(c.all, s)
	}
	if main == nil {
		return nil, errors.New("缺少 global main 配置")
	}
	c.wan = main.get("wan", "wan")
	c.wan6 = main.get("wan6", "wan6")
	if !identifier.MatchString(c.wan) || !identifier.MatchString(c.wan6) {
		return nil, errors.New("WAN 接口名无效")
	}
	if main["enabled"] != "1" {
		c.all = nil
		clear(c.byName)
		return c, nil
	}
	c.enabled = true
	c.persistentHistory = main["persist_history"] == "1"
	for _, family := range []string{ipv4, ipv6} {
		for _, key := range []string{"servers_" + family, "tcp_servers_" + family, "tcp_keepalive_" + family} {
			for i, server := range strings.Fields(main[key]) {
				if !validSTUNServer(server, family) {
					return nil, fmt.Errorf("全局 %s 列表第 %d 项无效", key, i+1)
				}
			}
		}
	}
	// Store the effective pool in each runtime rule so that reload detects
	// changes to inherited servers without rewriting the source configuration.
	if err := main.checkRange("global_connections", 1, 1000000); err != nil {
		return nil, err
	}
	for i, s := range c.all {
		if s[".type"] == "job" && s["action"] == "webhook" && s["hook_template"] != "" {
			job, err := s.webhookTemplate(main)
			if err != nil {
				return nil, err
			}
			c.all[i], c.byName[s.id()] = job, job
		}
		if s[".type"] == "stun" || s[".type"] == "forward" {
			s = maps.Clone(s)
			if !s.direct6() && !s.mappingOnly() && s["nat46"] != "1" && s["target"] != "web" && s["target"] != "local" {
				s["global_connections"] = main["global_connections"]
				if id := s["filter"]; id != "" {
					filter := c.byName[id]
					if filter[".type"] != "waf" || filter["mode"] == "observe" {
						return nil, s.invalid("请选择启用的拦截策略")
					}
					s[".allow"], s[".deny"] = filter["allow"], filter["deny"]
					if s[".allow"] == "" && s[".deny"] == "" {
						return nil, s.invalid("策略缺少 IP 名单")
					}
				}
			}
			c.all[i], c.byName[s.id()] = s, s
		}
		if s[".type"] == "stun" {
			rule := maps.Clone(s)
			family := s.get("family", ipv4)
			if strings.TrimSpace(s["server"]) == "" {
				rule["server"] = main["servers_"+family]
				if s["proto"] == "tcp" && strings.TrimSpace(main["tcp_servers_"+family]) != "" {
					rule["server"] = main["tcp_servers_"+family]
				}
			}
			if s["proto"] == "tcp" && s["keepalive"] == "" && main["tcp_keepalive_"+family] != "" {
				rule["keepalive"] = main["tcp_keepalive_"+family]
			}
			c.all[i], c.byName[s.id()] = rule, rule
		}
	}
	sort.Slice(c.all, func(i, j int) bool { return c.all[i].id() < c.all[j].id() })
	ports := map[string]bool{}
	hosts := map[string]bool{}
	paths := map[string]bool{}
	qbTargets := map[string]bool{}
	exports := map[string]bool{}
	cfRecords := make(map[string]map[string]bool)
	owners := make(map[dnsTarget]string)
	defaults := map[webEndpoint]bool{}
	listeners := map[webEndpoint]bool{}
	for _, s := range c.all {
		kind := s[".type"]
		port, lastPort := portRange(s["port"])
		family := s.get("family", ipv4)
		if s["active_hours"] != "" {
			if _, err := s.inWindow(time.Now()); err != nil {
				return nil, err
			}
			c.windowRules = append(c.windowRules, s)
		}
		if s.webChild() {
			parent := c.byName[s["mapping"]]
			if parent[".type"] != "site" || parent.webChild() {
				return nil, s.invalid("请选择已启用的主站点")
			}
			prefix := s["path"]
			if raw, ok := strings.CutPrefix(prefix, "~"); ok {
				if _, err := regexp.Compile(raw); err != nil || len(raw) < 2 || len(raw) > 512 || !strings.HasPrefix(raw, "^") || s["action"] == "static" || s["rewrite"] != "" {
					return nil, s.invalid("正则路径请用 ~^ 开头，最长 512 字节，仅支持保留路径的反代、重定向和文本")
				}
			} else if prefix == "/" || !validProxyPath(prefix) {
				return nil, s.invalid("请填写规范的路径前缀，如 /api，不含末尾斜杠、查询参数或转义符")
			}
			if err := validateWebAction(s); err != nil {
				return nil, err
			}
			key := parent.id() + prefix
			if paths[key] {
				return nil, s.invalid("同一主站点下的路径前缀重复")
			}
			paths[key] = true
			continue
		}
		if kind == "site" || kind == "forward" || kind == "stun" {
			if family != ipv4 && family != ipv6 && !(kind == "site" && family == dual) {
				return nil, s.invalid("地址族无效")
			}
			if lastPort != port && (kind != "forward" || s["target"] == "web") {
				return nil, s.invalid("STUN 与 Web 入口须使用单个端口")
			}
			if port == 0 && !(s.direct6() && s["port"] == "mapped") {
				return nil, s.invalid("监听端口无效")
			}
		}
		switch kind {
		case "site":
			if s.get("access_log", "0") != "0" && s["access_log"] != "1" {
				return nil, s.invalid("访问日志开关须为 0 或 1")
			}
			tls := s["cert"] != ""
			host := s["host"]
			if ip, err := netip.ParseAddr(host); err == nil {
				if ip.Zone() != "" || ip.Is4In6() || (s.get("family", dual) != dual && ip.Is6() != (family == ipv6)) {
					return nil, s.invalid("站点 IP 与监听地址族不匹配")
				}
				if tls && c.byName[s["cert"]]["mode"] == "acme" && c.byName[s["cert"]]["challenge"] != "http" {
					return nil, s.invalid("IP 站点需要包含此 IP 的 PEM 证书或 HTTP-01 签发")
				}
				host = ip.String()
			} else if !hostname(host) {
				return nil, s.invalid("请填写小写域名、IPv4 或 IPv6 地址")
			}
			for _, ep := range s.webEndpoints() {
				if s["default_site"] == "1" {
					if defaults[ep] {
						return nil, s.invalid("同一端口只能有一个默认站点")
					}
					defaults[ep] = true
				}
				key := ep.family + "/" + net.JoinHostPort(host, strconv.Itoa(port))
				if hosts[key] {
					return nil, s.invalid("同一地址族的域名与端口重复")
				}
				hosts[key] = true
				if old, ok := listeners[ep]; ok && old != tls {
					return nil, s.invalid("同一地址族和端口的站点须统一使用 HTTP 或 HTTPS")
				}
				listeners[ep] = tls
			}
			cert := c.byName[s["cert"]]
			if tls && cert[".type"] != "cert" {
				return nil, s.invalid("引用的证书未启用")
			}
			if cert["mode"] == "acme" {
				// Validate the requested SAN before replacing a working shared certificate.
				requested := requestedCertificate(strings.Fields(cert["host"]))
				if requested.VerifyHostname(host) != nil {
					return nil, s.invalid("ACME 证书未覆盖站点域名，泛域名仅匹配一级子域")
				}
			}
			if s["policy"] != "" && c.byName[s["policy"]][".type"] != "waf" {
				return nil, s.invalid("引用的 WAF 未启用")
			}
			if err := validateWebAction(s); err != nil {
				return nil, err
			}
		case "stun", "forward":
			proto := s["proto"]
			if proto != "tcp" && proto != "udp" {
				return nil, s.invalid("请选择 TCP 或 UDP")
			}
			local := s["target"] == "web" || s["target"] == "local"
			switch s.get("rewrite_source", "0") {
			case "1":
				if kind != "stun" || !local || proto != "tcp" || s["nat46"] == "1" || s.number("dest", 0) <= 0 || s.number("dest", 0) == port {
					return nil, s.invalid("源端口修改需要本机 TCP 服务，服务端口须固定且与 STUN 本地端口不同")
				}
			case "0":
			default:
				return nil, s.invalid("源端口修改开关须为 0 或 1")
			}
			if err := s.validateForwardLimits(); err != nil {
				return nil, s.invalid(err.Error())
			}
			if s.direct6() {
				if err := c.validateDirect6(s); err != nil {
					return nil, err
				}
				continue
			}
			for p := port; p <= lastPort; p++ {
				key := family + "/" + proto + ":" + strconv.Itoa(p)
				if ports[key] {
					return nil, s.invalid("同一地址族和协议的入口端口重复")
				}
				ports[key] = true
			}
			if s["rewrite_source"] == "1" {
				key := family + "/" + proto + ":" + strconv.Itoa(s.number("dest", 0))
				if ports[key] {
					return nil, s.invalid("改写后的服务端口与其他入口冲突")
				}
				ports[key] = true
			}
			if s.usesWANLookup() {
				name, raw, pinned := strings.Cut(s["lookup"], " | ")
				if !identifier.MatchString(name) {
					return nil, s.invalid("请填写 STUN 出口逻辑接口名")
				}
				if pinned && strings.HasPrefix(raw, "~") {
					if len(raw) < 2 || len(raw) > 129 || strings.ContainsAny(raw, " \t\r\n") {
						return nil, s.invalid("STUN 绑定筛选请使用 ~ 加 1 至 128 字节的地址正则")
					}
					pattern, err := regexp.Compile("(?i)" + strings.TrimPrefix(raw, "~"))
					if err != nil {
						return nil, s.invalid("STUN 绑定地址正则无效")
					}
					if c.stunFilters == nil {
						c.stunFilters = make(map[string]*regexp.Regexp)
					}
					c.stunFilters[s.id()] = pattern
				} else if pinned {
					addr, err := netip.ParseAddr(raw)
					if err != nil || !addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" || addr.Is6() != (family == ipv6) {
						return nil, s.invalid("STUN 绑定地址须为同地址族的接口单播地址")
					}
				}
			} else if s["lookup"] != "" && (family != ipv6 || s["target"] != "web" || !identifier.MatchString(s["lookup"])) {
				return nil, s.invalid("仅 IPv6 Web 或主机后缀规则可指定取址逻辑接口")
			}
			if local && proto != "tcp" {
				return nil, s.invalid("本机服务仅支持 TCP")
			}
			if s.mappingOnly() {
				if s["dest"] != "" || s["mapping"] != "" || s["endpoint"] != "" || s["nat46"] == "1" || s.hasLimits() {
					return nil, s.invalid("仅打洞时请清空目标端口、跟随映射、qB 联动及转发选项")
				}
			} else if s["dest"] == "mapped" {
				if lastPort != port {
					return nil, s.invalid("端口范围不能跟随单个映射端口")
				}
				if local {
					return nil, s.invalid("本机服务需要固定的目标端口")
				}
				if kind == "forward" || s.followsPort() {
					source := c.byName[s["mapping"]]
					if source[".type"] != "stun" || source.get("family", ipv4) != family || source["nat46"] == "1" || s["nat46"] == "1" {
						return nil, s.invalid("跟随端口需要同地址族的已启用 STUN 规则，双方均须关闭跨族转发")
					}
					if source.followsPort() {
						return nil, s.invalid("不能跟随自身或已跟随其他端口的 STUN 规则")
					}
					if kind == "stun" && s["endpoint"] != "" {
						return nil, s.invalid("请在提供目标端口的 STUN 规则上配置 qBittorrent 联动")
					}
				}
			} else if first, last := portRange(s["dest"]); first == 0 || last-first != lastPort-port {
				return nil, s.invalid("目标端口无效或与入口范围长度不同，单条最多 256 个端口")
			}
			if s["nat46"] == "1" {
				if err := validatePool(s["target"], translationFor(family).family); err != nil {
					return nil, s.invalid("跨族转发需要另一地址族的主机地址或域名")
				}
			} else if s.get("nat46", "0") != "0" {
				return nil, s.invalid("内核跨族转发开关须为 0 或 1")
			} else if !s.mappingOnly() && !local && !validTarget(s["target"], family) {
				if err := validatePool(s["target"], family); err != nil {
					return nil, s.invalid(err.Error())
				}
			}
			if kind == "stun" {
				if err := s.validateLease(); err != nil {
					return nil, s.invalid(err.Error())
				}
				if s["target"] == "local" && port == s.number("dest", 0) {
					return nil, s.invalid("STUN 本地端口与本机服务端口须不同")
				}
				if s["qb_secret"] != "" && (s["endpoint"] == "" || !identifier.MatchString(s["qb_secret"])) {
					return nil, s.invalid("请检查 qBittorrent 凭据文件名")
				}
				if s["endpoint"] != "" {
					key := qbEndpointKey(s["endpoint"])
					if s["dest"] != "mapped" || key == "" {
						return nil, s.invalid("联动 qBittorrent 需使用 mapped 目标端口及有效的 Web API 地址")
					}
					if qbTargets[key] {
						return nil, s.invalid("同一个 qBittorrent 监听端口只能跟随一条穿透规则")
					}
					qbTargets[key] = true
				}
				if s["keepalive"] != "off" {
					for _, target := range strings.Fields(s["keepalive"]) {
						if proto != "tcp" || !validSTUNServer(target, family) {
							return nil, s.invalid("独立 TCP 保活目标的协议、地址族或端口无效")
						}
					}
				}
				servers := strings.Fields(s["server"])
				if len(servers) == 0 {
					return nil, s.invalid("请填写 STUN 服务器或设置对应地址族的全局列表")
				}
				for i, server := range servers {
					if !validSTUNServer(server, family) {
						return nil, s.invalid(fmt.Sprintf("第 %d 个 STUN 服务器地址、端口或地址族无效", i+1))
					}
				}
				if n := s.number("interval", 15); n < 5 || n > 25 {
					return nil, s.invalid("保活间隔须在 5 至 25 秒之间")
				}
				if err := s.checkRange("timeout", 1, 10); err != nil {
					return nil, s.invalid(err.Error())
				}
				if err := s.checkRange("attempts", 1, 8); err != nil {
					return nil, s.invalid(err.Error())
				}
				if err := s.checkRange("retry_interval", 1, 60); err != nil {
					return nil, s.invalid(err.Error())
				}
			}
		case "ddns":
			if err := s.validateDNSOptions(); err != nil {
				return nil, s.invalid(err.Error())
			}
			if s["lease_file"] != "" && (s["source"] != "odhcpd6" || !identifier.MatchString(s["lease_file"])) {
				return nil, s.invalid("请检查租约文件名")
			}
			if err := s.checkRange("first_delay", 0, 3600); err != nil {
				return nil, s.invalid(err.Error())
			}
			if mode := s.get("compare_dns", "0"); mode != "0" && (mode != "1" || s["source"] == "stun_txt" || s["proxied"] == "1") {
				return nil, s.invalid("解析回查仅适用于直连 A 或 AAAA 记录")
			}
			if err := s.checkRange("force_interval", 60, 2592000); err != nil {
				return nil, s.invalid(err.Error())
			}
			minimum := 60
			switch s["source"] {
			case "interface4", "interface6", "host6", "odhcpd6", "mac6", "forward6":
				minimum = 30
			}
			if interval := s.number("interval", 300); !validRecordName(s) || interval < minimum || interval > 86400 {
				return nil, s.invalid("域名或更新周期无效")
			}
			switch s["source"] {
			case "forward6":
				rule := c.byName[s["mapping"]]
				if rule[".type"] != "forward" || rule["family"] != ipv6 || (!rule.direct6() && rule["target"] != "web") {
					return nil, s.invalid("请选择已启用的 IPv6 主机放行或 Web 转发规则")
				}
			case "stun", "stun_txt":
				if c.byName[s["mapping"]][".type"] != "stun" {
					return nil, s.invalid("引用的 STUN 未启用")
				}
				if s["source"] == "stun_txt" && !s.hasDNSAPI() {
					return nil, s.invalid("请选择支持 TXT 的 DNS 服务商")
				}
			case "https4", "https6":
				urls := strings.Fields(s["lookup"])
				if len(urls) == 0 || len(urls) > 5 {
					return nil, s.invalid("请填写 1 至 5 个 HTTPS 查 IP 地址")
				}
				for _, raw := range urls {
					if !validHTTPS(raw) {
						return nil, s.invalid("查 IP 地址须为 HTTPS")
					}
				}
			case "interface4", "interface6", "host6", "odhcpd6", "mac6":
				name, match, filtered := strings.Cut(s["lookup"], " | ")
				if !identifier.MatchString(name) {
					return nil, s.invalid("请填写取址逻辑接口名")
				}
				if filtered {
					if s["source"] != "interface4" && s["source"] != "interface6" {
						return nil, s.invalid("只有指定逻辑接口取址支持地址筛选")
					}
					if match == "@online" && !validHTTPS(s["online_url"]) {
						return nil, s.invalid("联网择址须填写返回纯文本地址的 HTTPS 查 IP 网址")
					}
					if c.filters == nil {
						c.filters = make(map[string]addressFilter)
					}
					if _, ok := c.filters[match]; !ok {
						filter, err := parseAddressFilter(match)
						if err != nil {
							return nil, s.invalid(err.Error())
						}
						c.filters[match] = filter
					}
				}
				if (s["source"] == "host6" || s["source"] == "odhcpd6" || s["source"] == "mac6") && name == c.wan6 || s["source"] == "mac6" && name == c.wan {
					return nil, s.invalid("内网主机取址须选择独立于 WAN6 的内网逻辑接口")
				}
				if s["source"] == "host6" && !validHostSuffix(strings.TrimPrefix(strings.ToLower(s["target"]), "fe80")) {
					return nil, s.invalid("请填写固定的 IPv6 主机后缀或链路本地地址，如 ::42 或 fe80::42")
				}
				if s["source"] == "odhcpd6" && !duidPattern.MatchString(s["target"]) {
					return nil, s.invalid("请填写 DHCPv6 客户端的十六进制 DUID")
				}
				if s["source"] == "mac6" && !validHostMAC(s["target"]) {
					return nil, s.invalid("请填写内网主机的单播 MAC 地址，如 02:11:22:33:44:55")
				}
			case "script4", "script6":
				if !identifier.MatchString(s["script"]) {
					return nil, s.invalid("请填写取址脚本文件名")
				}
			case "wan", "wan6", "static":
			default:
				return nil, s.invalid("地址来源无效")
			}
			switch s["provider"] {
			case "cloudflare":
				if ttl := s.number("ttl", 1); ttl != 1 && (ttl < 60 || ttl > 86400) {
					return nil, s.invalid("Cloudflare TTL 须为 1（自动）或 60～86400 秒")
				}
				if p := s["proxied"]; p != "" && (s["source"] == "stun_txt" || (p != "0" && p != "1")) {
					return nil, s.invalid("仅 A/AAAA 可设置 Cloudflare 代理开关")
				}
				if s["proxied"] == "1" && s.number("ttl", 1) != 1 {
					return nil, s.invalid("Cloudflare 代理记录须使用自动 TTL")
				}
				if !validCF(s) {
					return nil, s.invalid("请检查 Cloudflare 区域设置和 API 凭据")
				}
				key := s["host"] + "/" + c.recordType(s)
				id := strings.ToLower(s["record_id"])
				if id != "" && (s["source"] == "stun_txt" || !zoneID.MatchString(id)) {
					return nil, s.invalid("仅 A/AAAA 可指定 32 位十六进制 Cloudflare 记录 ID")
				}
				ids := cfRecords[key]
				if ids == nil {
					ids = make(map[string]bool)
					cfRecords[key] = ids
				} else if id == "" || ids[""] || ids[id] {
					return nil, s.invalid("同名同类型的 Cloudflare 规则须分别绑定不同记录 ID")
				}
				ids[id] = true
			case "script":
			case "alidns", "dnspod", tencentV3, "duckdns", "freemyip", "dynv6", "desec", "godaddy":
				if !identifier.MatchString(s["secret"]) {
					return nil, s.invalid("请填写凭据文件名")
				}
			case "callback":
				if err := c.validateWebhook(s); err != nil {
					return nil, s.invalid(err.Error())
				}
			case "dyndns", "noip", "dynu", "pubyun":
				if s["provider"] == "dyndns" && !validHTTPS(s["endpoint"]) || !identifier.MatchString(s["secret"]) || s["user"] == "" || strings.ContainsAny(s["user"], ":\r\n") {
					return nil, s.invalid("DynDNS2 配置无效")
				}
			default:
				if _, ok := dnsAdapters[s["provider"]]; !ok {
					return nil, s.invalid("DNS 服务商无效")
				}
			}
			if target, ok := c.dnsTarget(s); ok {
				if first, found := owners[target]; found {
					err := s.invalid("与 " + first + " 重复写入同一 DNS 记录，请检查来源和线路")
					if strict {
						return nil, err
					}
					// An upgrade must not take unrelated forwarding or Web rules down.
					if c.dnsConflicts == nil {
						c.dnsConflicts = make(map[string]error)
					}
					c.dnsConflicts[first], c.dnsConflicts[s.id()] = err, err
				} else {
					owners[target] = s.id()
				}
			}
		case "cert":
			for _, key := range []string{"export", "deploy_script"} {
				if s[key] != "" && !identifier.MatchString(s[key]) {
					return nil, s.invalid("证书导出名或脚本名称无效")
				}
			}
			if path := s["export"]; path != "" {
				if exports[path] {
					return nil, s.invalid("证书导出名重复")
				}
				exports[path] = true
			}
			switch s["mode"] {
			case "pem":
				if !validPEMPath(s["chain"]) || !validPEMPath(s["key"]) {
					return nil, s.invalid("证书和私钥请使用 /etc/ 下的绝对路径")
				}
			case "acme":
				if days := s.number("renew_days", 30); days < 1 || days > 60 {
					return nil, s.invalid("续期窗口须为 1 至 60 天")
				}
				if !s.validOrder() || !strings.Contains(s["email"], "@") || s["agree"] != "1" {
					return nil, s.invalid("请检查证书域名、区域、DNS、算法、CA、邮箱、凭据和 ACME 条款")
				}
			default:
				return nil, s.invalid("证书来源无效")
			}
		case "job":
			if err := s.checkRange("delay", 0, 86400); err != nil {
				return nil, s.invalid(err.Error())
			}
			if s["action"] == "script" && s["schedule"] == "@stun" {
				if !identifier.MatchString(s["script"]) || c.byName[s["mapping"]][".type"] != "stun" {
					return nil, s.invalid("请选择启用的 STUN 规则和预装脚本")
				}
				continue
			}
			if s["action"] == "mail" {
				if s["schedule"] != "@stun" || c.byName[s["mapping"]][".type"] != "stun" {
					return nil, s.invalid("邮件通知须使用 @stun 并关联已启用的 STUN 规则")
				}
				if !validMailServer(s["server"]) || !validMailbox(s["email"]) || !validMailbox(s["recipient"]) || !identifier.MatchString(s["secret"]) {
					return nil, s.invalid("请检查 SMTPS 服务器、发件邮箱、收件邮箱和凭据文件名")
				}
				continue
			}
			if s["action"] == "check" {
				kind := c.byName[s["mapping"]][".type"]
				if kind != "stun" && kind != "forward" {
					return nil, s.invalid("请选择已启用的 STUN 或端口转发规则")
				}
				if !validProbeURL(s["endpoint"]) || !identifier.MatchString(s["secret"]) {
					return nil, s.invalid("请填写固定的 HTTPS 检测地址和凭据文件名")
				}
				if s["schedule"] == "@manual" {
					continue
				}
			}
			if s["action"] == "webhook" {
				if err := c.validateWebhook(s); err != nil {
					return nil, s.invalid(err.Error())
				}
				if s["schedule"] == "@stun" || s["schedule"] == "@ddns" || s["schedule"] == "@cert" {
					continue
				}
			}
			if err := validateSchedule(s); err != nil {
				return nil, s.invalid(err.Error())
			}
			switch s["action"] {
			case "sync", "ddns", "cert", "webhook", "check", "backup":
			case "group":
				names := strings.Fields(s["tasks"])
				if len(names) == 0 || len(names) > 16 {
					return nil, s.invalid("任务组限 1 至 16 个子任务")
				}
				seen := map[string]bool{}
				for _, name := range names {
					child := c.byName[name]
					if child[".type"] != "job" || child["action"] == "group" || child["schedule"] != "@manual" || seen[name] {
						return nil, s.invalid("请选择不同的、仅手动执行的非组任务")
					}
					seen[name] = true
				}
			case "script":
				if !identifier.MatchString(s["script"]) {
					return nil, s.invalid("请填写脚本文件名")
				}
			default:
				return nil, s.invalid("任务动作无效")
			}
		case "waf": // Compiled once when preparing the Web listeners.
		default:
			return nil, s.invalid("未知模块")
		}
	}
	for _, s := range c.all {
		if s.direct6() || (s[".type"] != "forward" && s[".type"] != "stun") {
			continue
		}
		port, last := portRange(s["port"])
		dest := s.number("dest", 0)
		family := s.get("family", ipv4)
		if s["target"] == "web" {
			if _, ok := listeners[webEndpoint{family, dest}]; !ok || s["proto"] != "tcp" {
				return nil, s.invalid("web 仅能指向同地址族已启用的 TCP 站点端口")
			}
		}
		for p := port; p <= last; p++ {
			if _, used := listeners[webEndpoint{family, p}]; used && s["proto"] == "tcp" && !s.webAccess() {
				return nil, s.invalid("入口与 Web 监听冲突，请更换入口端口")
			}
		}
		if s["rewrite_source"] == "1" && s["target"] == "local" {
			if _, used := listeners[webEndpoint{family, dest}]; used {
				return nil, s.invalid("改写后的本机服务端口已由 Web 站点监听")
			}
		}
	}
	return c, nil
}

func (c *settings) recordType(s section) string {
	switch s["source"] {
	case "static":
		return s["record_type"]
	case "stun_txt":
		return "TXT"
	case "wan6", "interface6", "host6", "odhcpd6", "mac6", "script6", "https6", "forward6":
		return "AAAA"
	case "stun":
		if c.byName[s["mapping"]]["family"] == ipv6 {
			return "AAAA"
		}
	}
	return "A"
}
func validHTTPS(raw string) bool { return strings.HasPrefix(raw, "https://") && webURL(raw) }

func validProbeURL(raw string) bool {
	if len(raw) > 2048 || !validHTTPS(raw) || strings.ContainsAny(raw, "{}?#") {
		return false
	}
	u, _ := url.Parse(raw)
	if u.Port() == "" {
		return true
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port > 0
}
func validCF(s section) bool {
	return (s["zone"] == "" || zoneID.MatchString(s["zone"])) && identifier.MatchString(s["secret"])
}
