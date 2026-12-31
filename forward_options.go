package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

const maxPoolTargets = 4

func validatePool(raw, family string) error {
	parts := strings.Fields(raw)
	if len(parts) == 0 || len(parts) > maxPoolTargets {
		return errors.New("请填写 1 至 4 个同族内网地址或完整域名，用空格分隔")
	}
	for _, host := range parts {
		if validTarget(host, family) {
			continue
		}
		if !hostname(host) || !strings.Contains(host, ".") || strings.Trim(host, "0123456789.") == "" {
			return errors.New("目标需要同族内网地址、完整域名或单独的 web、local")
		}
	}
	return nil
}

func (s section) mappingOnly() bool {
	return s[".type"] == "stun" && s["target"] == "none"
}

func (s section) usesWANLookup() bool {
	return s["lookup"] != "" && (s[".type"] == "stun" || s[".type"] == "forward" && !s.direct6() && s["target"] != "web")
}

var forwardLimitKeys = []string{"max_connections", "ip_connections", "port_connections", "global_connections", "rate_kib", "rate_in_kib", "rate_out_kib", "ip_rate_kib", "ip_rate_in_kib", "ip_rate_out_kib", "port_rate_kib", "port_rate_in_kib", "port_rate_out_kib", "flow_rate_kib", "flow_rate_in_kib", "flow_rate_out_kib"}

func (s section) connectionLimit() bool {
	return slices.ContainsFunc(forwardLimitKeys[:4], func(key string) bool { return s[key] != "" })
}

func (s section) hasRateLimit() bool {
	return slices.ContainsFunc(forwardLimitKeys[4:], func(key string) bool { return s[key] != "" })
}

func (s section) hasLimits() bool {
	return s.connectionLimit() || s.hasRateLimit() || s["filter"] != "" || s["access_log"] == "1"
}

func (s section) validateForwardLimits() error {
	if !s.hasLimits() {
		return nil
	}
	if s.direct6() || s["nat46"] == "1" || s["target"] == "local" || s["target"] == "web" {
		return errors.New("连接与速率限制只适用于同族内网 DNAT")
	}
	for _, key := range forwardLimitKeys[:4] {
		if err := s.checkRange(key, 1, 1000000); err != nil {
			return err
		}
	}
	for _, key := range forwardLimitKeys[4:] {
		if err := s.checkRange(key, 1, 10000000); err != nil {
			return err
		}
	}
	return nil
}

func (r *routeGroup) hasForwardOptions() bool {
	return r.standardHooks > 0 && r.baseHooks > r.standardHooks
}

func (r *routeGroup) missingLimit(s section) bool {
	return r.connLimitMissing && s.connectionLimit()
}

// Some OpenWrt images provide nft_limit and nft_numgen without nft_connlimit.
// Probe only when requested and before the first fw4 transaction. A missing
// expression must not disable other rules or install an uncapped DNAT.
func (r *routeGroup) checkConnectionLimit(ctx context.Context) {
	if !slices.ContainsFunc(r.routes, func(s section) bool { return s.connectionLimit() }) {
		return
	}
	check, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(check, "nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(`add table inet qd_check_count
add chain inet qd_check_count check_count
add rule inet qd_check_count check_count ct state new ct count over 1 drop
`)
	if cmd.Run() == nil {
		return
	}
	r.connLimitMissing = true
	r.prepareForwardOptions()
	if r.cross != nil {
		r.addTranslationHooks()
	}
}

func (r *routeGroup) prepareForwardOptions() {
	if r.standardHooks == 0 {
		r.standardHooks = len(r.hooks)
	}
	r.hooks = r.hooks[:r.standardHooks]
	r.poolNames, r.pools, r.crossPools = nil, nil, nil
	var tcp, udp, rateLimited bool
	for _, s := range r.routes {
		if r.missingLimit(s) || s.mappingOnly() {
			continue
		}
		if s.hasLimits() {
			r.addLimitHooks(s)
			rateLimited = rateLimited || s.hasRateLimit()
		}
		target := s["target"]
		family := r.family
		if s["nat46"] == "1" {
			family = translationFor(r.family).family
		}
		if s.direct6() || target == "local" || target == "web" || validTarget(target, family) {
			continue
		}
		if r.poolNames == nil {
			r.poolNames = make(map[string][]string)
		}
		r.poolNames[s.id()] = strings.Fields(target)
		if s["nat46"] == "1" {
			if r.crossPools == nil {
				r.crossPools = map[string]bool{}
			}
			r.crossPools[s.id()] = true
			continue
		}
		tcp = tcp || s["proto"] == "tcp"
		udp = udp || s["proto"] == "udp"
	}
	if rateLimited {
		r.addOffloadHook()
	}
	if tcp {
		r.addPoolHooks("tcp")
	}
	if udp {
		r.addPoolHooks("udp")
	}
	if r.poolNames != nil {
		r.pools = r.poolSnapshot(nil)
	}
	r.baseHooks = len(r.hooks)
}

// Snapshots are immutable after publication. Only validated addresses ever enter nft.
func (r *routeGroup) poolSnapshot(resolved map[string][]netip.Addr) map[string][]netip.Addr {
	pools := make(map[string][]netip.Addr, len(r.poolNames))
	for id, names := range r.poolNames {
		var targets []netip.Addr
		for _, name := range names {
			addresses := resolved[name]
			if ip, err := netip.ParseAddr(name); err == nil {
				addresses = []netip.Addr{ip}
			}
			for _, ip := range addresses {
				if len(targets) == maxPoolTargets {
					break
				}
				ip = ip.Unmap()
				family := r.family
				if r.crossPools[id] {
					family = translationFor(r.family).family
				}
				if validTarget(ip.String(), family) && !slices.Contains(targets, ip) {
					targets = append(targets, ip)
				}
			}
		}
		pools[id] = targets
	}
	return pools
}

// DNS I/O runs off the binding loop. A failed lookup removes that name's
// entries on the next refresh; existing conntrack sessions keep their DNAT.
func (r *routeGroup) resolvePools(ctx context.Context) <-chan map[string][]netip.Addr {
	var hosts []string
	for _, names := range r.poolNames {
		for _, name := range names {
			if _, err := netip.ParseAddr(name); err != nil && !slices.Contains(hosts, name) {
				hosts = append(hosts, name)
			}
		}
	}
	if len(hosts) == 0 {
		return nil
	}
	updates := make(chan map[string][]netip.Addr)
	network := "ip4"
	if r.family == ipv6 {
		network = "ip6"
	}
	if len(r.crossPools) > 0 {
		network = "ip"
	}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for ctx.Err() == nil {
			resolved := make(map[string][]netip.Addr, len(hosts))
			for _, host := range hosts {
				if ctx.Err() != nil {
					return
				}
				lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
				ips, err := net.DefaultResolver.LookupNetIP(lookup, network, host)
				cancel()
				if err == nil {
					resolved[host] = ips
				}
			}
			select {
			case <-ctx.Done():
				return
			case updates <- r.poolSnapshot(resolved):
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return updates
}

func (r *routeGroup) poolMap(proto string, slot int) string {
	return r.prefix + "pool_" + proto + "_" + strconv.Itoa(slot)
}

// DNAT is evaluated only on the first packet. With N entries, slot N is
// selected with probability 1/N; a missing slot falls through to the next.
func (r *routeGroup) addPoolHooks(proto string) {
	ip := "ip"
	if r.family == ipv6 {
		ip = "ip6"
	}
	addrPort := r.family + "_addr . inet_service"
	for slot := maxPoolTargets; slot > 0; slot-- {
		name := r.poolMap(proto, slot)
		rule := "meta nfproto " + r.family + " meta l4proto " + proto + " "
		if slot > 1 {
			rule += fmt.Sprintf("numgen random mod %d == 0 ", slot)
		}
		rule += fmt.Sprintf("dnat %s to iifname . %s daddr . %s dport map @%s", ip, ip, proto, name)
		r.hooks = append(r.hooks, hook{"map", name, "ifname . " + addrPort + " : " + addrPort, "dstnat", rule})
	}
}

func (r *routeGroup) limitName(s section, key string) string {
	if key == "global_connections" {
		return r.prefix + "cap_global_" + s["proto"] + "_" + s[key]
	}
	return r.prefix + "cap_" + s.id() + "_" + key + "_" + strconv.Itoa(s.number(key, 0))
}

func (r *routeGroup) limitType() string {
	tuple := r.family + "_addr . inet_service"
	return tuple + " . " + tuple
}

func (r *routeGroup) limitTuple() string {
	ip := "ip"
	if r.family == ipv6 {
		ip = "ip6"
	}
	return fmt.Sprintf("ct original %s daddr . ct original proto-dst . ct reply %s saddr . ct reply proto-src ", ip, ip)
}

// The firmware's regular chain returns to fw4's forward policy on a match.
// A single set lookup per family covers both directions and all rate caps.
const offloadChain = "qd_flow_offload"

func (r *routeGroup) offloadNote(rules string) string {
	count := strings.Count(rules, "flow add @") + strings.Count(rules, "flow offload @")
	if count == 0 {
		return ""
	}
	guard := hook{name: r.prefix + "no_offload", chain: offloadChain}
	if count != 1 || !strings.Contains(chainRules(rules, "forward"), "jump "+offloadChain+" ") ||
		!guard.attached(chainRules(rules, offloadChain)) {
		return " · fw4 未完整排除限速连接，流量卸载可能绕过限速"
	}
	_, ft, _ := strings.Cut(rules, "flowtable ft {")
	ft, _, _ = strings.Cut(ft, "\n\t}")
	if strings.Contains(ft, "flags offload") {
		return " · 新连接已排除 fw4 软硬件卸载，已卸载连接需重连"
	}
	return " · 新连接已排除 fw4 软件卸载，已卸载连接需重连"
}

func (r *routeGroup) addOffloadHook() {
	name := r.prefix + "no_offload"
	rule := "meta nfproto " + r.family + " ct status dnat meta l4proto . " + r.limitTuple() + "@" + name + " counter return"
	r.hooks = append(r.hooks, hook{"set", name, "inet_proto . " + r.limitType(), offloadChain, rule})
}

func (r *routeGroup) addLimitHooks(s section) {
	match := fmt.Sprintf("meta nfproto %s meta l4proto %s ct status dnat ", r.family, s["proto"])
	tuple := r.limitTuple()
	ip := "ip"
	if r.family == ipv6 {
		ip = "ip6"
	}
	src := "ct original " + ip + " saddr"
	for _, key := range s.capKeys() {
		name := r.limitName(s, key)
		if key == "global_connections" && slices.ContainsFunc(r.hooks, func(h hook) bool { return h.name == name }) {
			continue
		}
		check := fmt.Sprintf("limit rate over %d kbytes/second", s.number(key, 0))
		direction := ""
		switch {
		case strings.HasSuffix(key, "connections"):
			direction = "ct direction original ct state new "
			check = fmt.Sprintf("ct count over %d", s.number(key, 0))
		case strings.HasSuffix(key, "_in_kib"):
			direction = "ct direction original "
		case strings.HasSuffix(key, "_out_kib"):
			direction = "ct direction reply "
		}
		meter := ""
		switch {
		case strings.HasPrefix(key, "ip_"):
			meter = src
		case strings.HasPrefix(key, "port_"):
			meter = "ct original proto-dst"
		case strings.HasPrefix(key, "flow_"):
			meter = src + " . ct original proto-src . ct original proto-dst"
		}
		if meter != "" {
			timeout := " timeout 60s"
			if strings.HasSuffix(key, "connections") {
				timeout = ""
			}
			check = fmt.Sprintf("meter %s_m size 2048 { %s%s %s }", name, meter, timeout, check)
		}
		action := "drop"
		if key == "log" {
			direction = "ct direction original ct state new "
			check = "limit rate 5/second"
			action = fmt.Sprintf("log prefix %q", "qingdu "+s.id()+" ")
		}
		if key == "allow" || key == "deny" {
			direction = "ct direction original "
			check = s.sourceMatch(key, r.family, src)
			if check == "" {
				continue
			}
		}
		rule := match + tuple + "@" + name + " " + direction + check + " counter " + action + " comment \"qingdu-cap\""
		r.hooks = append(r.hooks, hook{"set", name, r.limitType(), "mangle_forward", rule})
	}

}

func (r *routeGroup) addLimitEntries(b *strings.Builder, s section, w uplink, port int, target string, dest int) {
	if s.hasRateLimit() {
		fmt.Fprintf(b, "add element inet fw4 %sno_offload { %s . %s . %d . %s . %d }\n", r.prefix, s["proto"], w.addr, port, target, dest)
	}
	for _, key := range s.capKeys() {
		if key != "deny" || s.sourceMatch(key, r.family, "") != "" {
			fmt.Fprintf(b, "add element inet fw4 %s { %s . %d . %s . %d }\n", r.limitName(s, key), w.addr, port, target, dest)
		}
	}
}

// A kernel without an optional expression can still serve unrelated rules.
// Exclude every affected rule entirely, including its DNAT and accept entries.
func (r *routeGroup) syncStandardRoutes(ctx context.Context, wan uplink, active map[string]observation) error {
	base := routeGroup{
		family: r.family, prefix: r.prefix, lookups: r.lookups, directWAN: r.directWAN,
		hooks: r.hooks[:r.standardHooks], bindSource: r.bindSource, blockedDevices: r.blockedDevices,
		cross: r.cross, crossErr: r.crossErr, stunFilters: r.stunFilters,
	}
	if r.cross != nil {
		base.hooks = append(slices.Clone(base.hooks), r.hooks[r.baseHooks:]...)
	}
	for _, s := range r.routes {
		if _, pooled := r.pools[s.id()]; !pooled && !s.hasLimits() {
			base.routes = append(base.routes, s)
		}
	}
	err := r.syncFallback(ctx, wan, active, &base, r.hooks[r.standardHooks:r.baseHooks])
	if err == nil || r.cross == nil || ctx.Err() != nil {
		return err
	}
	// A firmware can lack both optional sets of expressions at once.
	r.crossErr = err
	base.cross = nil
	base.hooks = r.hooks[:r.standardHooks]
	return r.syncFallback(ctx, wan, active, &base, r.hooks[r.standardHooks:])
}

// Recovery after an unclean exit cannot depend on the current UCI rule list.
func (r *routeGroup) recoverLimitHooks(rules string) {
	for line := range strings.SplitSeq(chainRules(rules, "mangle_forward"), "\n") {
		if !strings.Contains(line, "comment \"qingdu-cap\"") {
			continue
		}
		for field := range strings.FieldsSeq(line) {
			if strings.HasPrefix(field, "@"+r.prefix+"cap_") {
				name := strings.TrimPrefix(field, "@")
				if !slices.ContainsFunc(r.hooks, func(h hook) bool { return h.name == name }) {
					r.hooks = append(r.hooks, hook{"set", name, r.limitType(), "mangle_forward", ""})
				}
			}
		}
	}
}

func (s section) capKeys() []string {
	var keys []string
	for _, key := range forwardLimitKeys {
		if s[key] != "" {
			keys = append(keys, key)
		}
	}
	if s["access_log"] == "1" {
		keys = append(keys, "log")
	}
	for _, key := range []string{"allow", "deny"} {
		if s["."+key] != "" {
			keys = append(keys, key)
		}
	}
	return keys
}
func (s section) sourceMatch(key, family, src string) string {
	list, _ := prefixes(s["."+key])
	var rows []string
	for _, p := range list {
		if p.Addr().Is6() == (family == ipv6) {
			rows = append(rows, p.Masked().String())
		}
	}
	if len(rows) == 0 {
		if key == "deny" {
			return ""
		}
		return "ct state new,established"
	}
	if key == "allow" {
		src += " !="
	}
	return src + " { " + strings.Join(rows, ", ") + " }"
}
