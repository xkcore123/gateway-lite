package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type uplink struct {
	device string
	addr   netip.Addr
}

type interfaceAddress struct {
	Address   string
	Mask      int
	Preferred *int64
	Valid     *int64
}

func (a interfaceAddress) current() bool {
	return (a.Preferred == nil || *a.Preferred > 0) && (a.Valid == nil || *a.Valid > 0)
}

// A prefix change can leave both the new and the deprecated address on a WAN.
// DDNS and the firewall must select the same usable destination.
func selectAddress(list []interfaceAddress, v6 bool) netip.Addr {
	var ula netip.Addr
	for _, item := range list {
		if !item.current() {
			continue
		}
		a, err := netip.ParseAddr(item.Address)
		if err != nil || a.Is6() != v6 || a.Is4In6() || a.Zone() != "" || !a.IsGlobalUnicast() {
			continue
		}
		if !v6 || globalIPv6.Contains(a) {
			return a
		}
		if a.IsPrivate() && !ula.IsValid() {
			ula = a
		}
	}
	return ula
}

type interfaceStatus struct {
	Up          bool
	Device      string             `json:"l3_device"`
	V4          []interfaceAddress `json:"ipv4-address"`
	V6          []interfaceAddress `json:"ipv6-address"`
	Assignments []struct {
		interfaceAddress
		Local interfaceAddress `json:"local-address"`
	} `json:"ipv6-prefix-assignment"`
}

func readInterface(ctx context.Context, name string) interfaceStatus {
	var data interfaceStatus
	if err := ubus(ctx, "network.interface."+name, "status", "{}", &data); err != nil || !data.Up || !deviceName.MatchString(data.Device) {
		return interfaceStatus{}
	}
	return data
}

// netifd reports router addresses from delegated prefixes separately.
func (data interfaceStatus) localIPv6() []interfaceAddress {
	list := data.V6[:len(data.V6):len(data.V6)]
	for _, prefix := range data.Assignments {
		if prefix.current() {
			local := prefix.Local
			if local.Mask == 0 {
				local.Mask = prefix.Mask
			}
			list = append(list, local)
		}
	}
	return list
}

func (data interfaceStatus) uplink(v6 bool) uplink {
	list := data.V4
	if v6 {
		list = data.V6
	}
	return uplink{data.Device, selectAddress(list, v6)}
}

// Each address family owns its bindings, nft objects and last successful publication.
// A WAN6 change must never flush IPv4 forwards or replace their STUN mappings.
type routeGroup struct {
	history             eventHistory
	stunFilters         map[string]*regexp.Regexp
	family, wan, prefix string
	routes              []section
	hooks               []hook
	baseHooks           int
	standardHooks       int
	pools               map[string][]netip.Addr
	reportedPools       map[string][]netip.Addr
	crossPools          map[string]bool
	poolNames           map[string][]string
	advancedErr         error
	connLimitMissing    bool
	includedHooks       []hook
	rateOffloadNote     string
	cross               *translation
	crossErr            error
	lookups             map[string]interfaceStatus
	blockedDevices      map[string]bool
	bindings            map[string]*bindingState
	bindSource          bool
	rewriteSource       bool
	directWAN           string
	refresh             chan struct{}
	cancel              context.CancelFunc
	done                chan struct{}
	mu                  sync.RWMutex
	status              string
	notes               map[string]string
	mappings            map[string]netip.AddrPort
	checks              []*publicCheck
	reportedWAN         uplink
	reportedLinks       map[string]uplink
	forwardTargets      map[string]netip.AddrPort
}

type hook struct{ kind, name, dataType, chain, rule string }

func (h hook) definition() string {
	return fmt.Sprintf("%s { type %s; flags timeout; timeout 45s; }\n", h.name, h.dataType)
}

func newRouteGroup(family string, c *settings) *routeGroup {
	r := &routeGroup{family: family, wan: c.wan, prefix: "qd_", refresh: make(chan struct{}, 1), stunFilters: c.stunFilters}
	ip := "ip"
	if family == ipv6 {
		r.wan, r.prefix, ip = c.wan6, "qd6_", "ip6"
	}
	addrPort := family + "_addr . inet_service"
	key := "ifname . " + addrPort
	for _, proto := range []string{"tcp", "udp"} {
		match := "meta nfproto " + family + " meta l4proto " + proto + " "
		name := r.prefix + proto
		dnat := fmt.Sprintf("dnat %s to iifname . %s daddr . %s dport map @%s", ip, ip, proto, name)
		r.hooks = append(r.hooks, hook{"map", name, key + " : " + addrPort, "dstnat", match + dnat})
		if family == ipv6 {
			// OpenWrt can restrict the default route to the WAN source prefixes.
			// Restore the DNAT reply source before the route lookup.
			name = r.prefix + "reply_" + proto
			tuple := fmt.Sprintf("ct original ip6 daddr . ct original proto-dst . ip6 saddr . %s sport @%s", proto, name)
			r.hooks = append(r.hooks, hook{"set", name, addrPort + " . " + addrPort, "mangle_prerouting", match + "ct direction reply ct status dnat " + tuple + " counter ip6 saddr set ct original ip6 daddr"})
		}
		// Match the WAN interface and both the original and translated destination.
		tuple := fmt.Sprintf("iifname . ct original %s daddr . ct original proto-dst . %s daddr . %s dport ", ip, ip, proto)
		name = r.prefix + "pass_" + proto
		r.hooks = append(r.hooks, hook{"set", name, key + " . " + addrPort, "forward_wan", match + "ct status dnat " + tuple + "@" + name + " counter accept"})
		if proto == "tcp" {
			name = r.prefix + "web"
			r.hooks = append(r.hooks, hook{"set", name, key + " . " + addrPort, "input_wan", match + tuple + "@" + name + " counter accept"})
		}
	}
	r.baseHooks = len(r.hooks)
	return r
}

// A WAN zone with masquerading rewrites a secondary local source address to
// the primary one. Exempt only local packets from the selected binding tuple.
func (r *routeGroup) addBindingHooks() {
	r.bindSource = true
	ip := "ip"
	if r.family == ipv6 {
		ip = "ip6"
	}
	for _, proto := range []string{"tcp", "udp"} {
		name := r.prefix + "bind_" + proto
		rule := fmt.Sprintf("meta iif 0 meta nfproto %s meta l4proto %s oifname . %s saddr . %s sport @%s counter return", r.family, proto, ip, proto, name)
		r.hooks = append(r.hooks, hook{"set", name, "ifname . " + r.family + "_addr . inet_service", "srcnat", rule})
	}
	r.baseHooks = len(r.hooks)
}

func sourceRewriteHook(family string) hook {
	ip, name := "ip", "qd_stun_snat"
	if family == ipv6 {
		ip, name = "ip6", "qd6_stun_snat"
	}
	tuple := family + "_addr . inet_service"
	key := "ifname . " + tuple + " . " + tuple
	rule := fmt.Sprintf("meta iif 0 meta nfproto %s meta l4proto tcp snat %s to oifname . %s saddr . tcp sport . %s daddr . tcp dport map @%s", family, ip, ip, ip, name)
	return hook{"map", name, key + " : " + tuple, "srcnat", rule}
}

func (r *routeGroup) addSourceRewriteHook() {
	r.rewriteSource = true
	r.hooks = append(r.hooks, sourceRewriteHook(r.family))
	r.baseHooks = len(r.hooks)
}

func (r *routeGroup) addDirect6Hooks() {
	for _, proto := range []string{"tcp", "udp"} {
		name := r.prefix + "lan6_" + proto
		rule := fmt.Sprintf("meta nfproto ipv6 meta l4proto %s ct direction original ct status & dnat == 0 iifname . oifname . ip6 daddr . %s dport @%s counter accept", proto, proto, name)
		r.hooks = append(r.hooks, hook{"set", name, "ifname . ifname . ipv6_addr . inet_service", "forward_wan", rule})
	}
	r.baseHooks = len(r.hooks)
}

// Use the /64 containing the router's LAN address, even for a larger delegation.
func (data interfaceStatus) hostIPv6(suffix string) netip.Addr {
	for _, item := range data.localIPv6() {
		if item.Mask < 1 || item.Mask > 64 {
			continue
		}
		local := selectAddress([]interfaceAddress{item}, true)
		if !globalIPv6.Contains(local) {
			continue
		}
		host := netip.MustParseAddr(suffix).As16()
		prefix := local.As16()
		copy(host[:8], prefix[:8])
		if host != prefix {
			return netip.AddrFrom16(host)
		}
		break
	}
	return netip.Addr{}
}

func (r *routeGroup) directEndpoint(s section, active map[string]observation) (netip.AddrPort, string) {
	wan := r.lookups[r.directWAN].Device
	lan := r.lookups[s["lookup"]]
	if wan == "" || lan.Device == "" || wan == lan.Device {
		return netip.AddrPort{}, "等待独立的 WAN6 和内网接口就绪"
	}
	addr := lan.hostIPv6(s["target"])
	if !addr.IsValid() {
		return netip.AddrPort{}, "等待接口 " + s["lookup"] + " 提供可用的 IPv6 主机地址"
	}
	port, _ := portRange(s["port"])
	if s["port"] == "mapped" {
		port = int(active[s["mapping"]].mapped.Port())
		if port == 0 {
			return netip.AddrPort{}, "等待 STUN 映射 · " + s["mapping"]
		}
	}
	return netip.AddrPortFrom(addr, uint16(port)), ""
}

var zoneEnd = regexp.MustCompile(`(?m)^[ 	]*jump (?:drop|reject|accept)_(?:from|to)_wan\b.*# handle ([0-9]+)`)

var forwardEnd = regexp.MustCompile("(?m)^[ 	]*jump handle_reject .*# handle ([0-9]+)")

var flowEntry = regexp.MustCompile(`(?m)^[ 	]*flow (?:add|offload) @ft comment "qingdu-flow" # handle ([0-9]+)$`)

var wanDNAT = regexp.MustCompile("(?m)^[^\n]*\\bjump dstnat_wan[ \t][^\n]*# handle ([0-9]+)")

const firewallRefreshInterval = 30 * time.Second

var wanSNAT = regexp.MustCompile("(?m)^[^\n]*\\bjump srcnat_wan[ \t][^\n]*# handle ([0-9]+)")

func (h hook) beforeMasquerade() bool {
	return h.chain == "srcnat" && (strings.Contains(h.name, "_bind_") || strings.HasSuffix(h.name, "_stun_snat"))
}

func chainRules(rules, name string) string {
	_, chain, ok := strings.Cut(rules, "chain "+name+" {")
	if !ok {
		return ""
	}
	chain, _, _ = strings.Cut(chain, "\n\t}")
	return chain
}

func (h hook) reference() string { return "@" + h.name + " " }

func (h hook) attached(chain string) bool {
	ref := h.reference()
	if strings.Count(chain, ref) != 1 {
		return false
	}
	if h.chain == offloadChain {
		pos := flowEntry.FindStringIndex(chain)
		return pos != nil && strings.Index(chain, ref) < pos[0]
	}
	if h.chain == "dstnat" {
		if wan := wanDNAT.FindStringIndex(chain); wan != nil {
			return strings.Index(chain, ref) < wan[0]
		}
	}
	if h.beforeMasquerade() {
		if wan := wanSNAT.FindStringIndex(chain); wan != nil {
			return strings.Index(chain, ref) < wan[0]
		}
	}
	return true
}

func (h hook) detach(b *strings.Builder, chain string) {
	ref := h.reference()
	for line := range strings.SplitSeq(chain, "\n") {
		if !strings.Contains(line, ref) {
			continue
		}
		_, raw, ok := strings.Cut(line, "# handle ")
		if handle, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64); ok && err == nil {
			fmt.Fprintf(b, "delete rule inet fw4 %s handle %d\n", h.chain, handle)
		}
	}
}

func (r *routeGroup) installHooks(rules string) (string, error) {
	var b strings.Builder
	for _, h := range r.hooks {
		chain := chainRules(rules, h.chain)
		if chain == "" && h.chain != offloadChain {
			return "", fmt.Errorf("fw4 %s 缺失", h.chain)
		}
		// nft 'add' accepts a matching existing object. fw4 reload may keep the maps.
		fmt.Fprintf(&b, "add %s inet fw4 %s", h.kind, h.definition())
		// Keep the set ready for a later fw4 reload that enables offload.
		// Only the opt-in firmware chain may receive a return verdict.
		if h.chain == offloadChain && !flowEntry.MatchString(chain) {
			continue
		}
		if h.attached(chain) {
			continue
		}
		h.detach(&b, chain)
		var anchor *regexp.Regexp
		switch h.chain {
		case "dstnat":
			anchor = wanDNAT
		case "srcnat":
			if h.beforeMasquerade() {
				anchor = wanSNAT
			}
		case "forward":
			anchor = forwardEnd
		case offloadChain:
			anchor = flowEntry
		case "forward_wan", "input_wan":
			anchor = zoneEnd
		}
		if anchor != nil {
			if pos := anchor.FindStringSubmatch(chain); pos != nil {
				fmt.Fprintf(&b, "insert rule inet fw4 %s position %s %s\n", h.chain, pos[1], h.rule)
				continue
			}
		}
		fmt.Fprintf(&b, "add rule inet fw4 %s %s\n", h.chain, h.rule)
	}
	return b.String(), nil
}

// An explicit STUN uplink is also the ingress key for the kernel rule.
// Losing the requested address must not silently move it to another WAN.
func (r *routeGroup) ruleUplink(s section, wan uplink) uplink {
	if !s.usesWANLookup() {
		return wan
	}
	name, raw, pinned := strings.Cut(s["lookup"], " | ")
	data := r.lookups[name]
	if r.blockedDevices[data.Device] {
		return uplink{}
	}
	if !pinned {
		return data.uplink(r.family == ipv6)
	}
	pattern := r.stunFilters[s.id()]
	want, err := netip.ParseAddr(raw)
	if pattern == nil && err != nil || data.Device == "" {
		return uplink{}
	}
	list := data.V4
	if r.family == ipv6 {
		list = data.localIPv6()
	}
	for _, item := range list {
		a, err := netip.ParseAddr(item.Address)
		if err != nil || !item.current() || !a.IsGlobalUnicast() || a.Is4In6() || a.Zone() != "" || a.Is6() != (r.family == ipv6) {
			continue
		}
		if a == want || pattern != nil && pattern.MatchString(a.String()) {
			return uplink{data.Device, a}
		}
	}
	return uplink{}
}

func (r *routeGroup) needsTranslation(wan uplink, active map[string]observation) bool {
	if r.cross == nil {
		return false
	}
	if wan.addr.IsValid() {
		return true
	}
	for _, rule := range r.routes {
		if rule["nat46"] == "1" && (rule[".type"] == "forward" || active[rule.id()].mapped.IsValid()) && r.ruleUplink(rule, wan).addr.IsValid() {
			return true
		}
	}
	return false
}

func (r *routeGroup) entries(wan uplink, active map[string]observation) string {
	var b strings.Builder
	for _, h := range r.hooks {
		// Dialers install short-lived per-peer entries before connect(2).
		// A concurrent refresh must not remove them between insertion and SYN.
		if active != nil && strings.HasSuffix(h.name, "_stun_snat") {
			continue
		}
		fmt.Fprintf(&b, "flush %s inet fw4 %s\n", h.kind, h.name)
	}
	if r.crossErr == nil && r.needsTranslation(wan, active) {
		for _, suffix := range []string{"csum", "snat", "masq", "mss"} {
			fmt.Fprintf(&b, "add element inet fw4 %sx_%s { %q }\n", r.prefix, suffix, r.cross.device)
		}
	}
	for _, s := range r.routes {
		if r.missingLimit(s) {
			continue
		}
		w := r.ruleUplink(s, wan)
		if w.device == "" || (w.addr.IsValid() && w.addr.Is6() != (r.family == ipv6)) {
			continue
		}
		first, last := s.ingressPorts()
		if s.direct6() {
			if endpoint, _ := r.directEndpoint(s, active); endpoint.IsValid() {
				for offset := 0; offset <= last-first; offset++ {
					fmt.Fprintf(&b, "add element inet fw4 %slan6_%s { %q . %q . %s . %d }\n", r.prefix, s["proto"],
						r.lookups[r.directWAN].Device, r.lookups[s["lookup"]].Device, endpoint.Addr(), int(endpoint.Port())+offset)
				}
			}
			continue
		}
		if !w.addr.IsValid() {
			continue
		}
		if s[".type"] == "stun" {
			if s["lookup"] != "" && s["rewrite_source"] != "1" && r.bindSource && active != nil {
				fmt.Fprintf(&b, "add element inet fw4 %sbind_%s { %q . %s . %d }\n", r.prefix, s["proto"], w.device, w.addr, first)
			}
			if s.mappingOnly() || !active[s.id()].mapped.IsValid() {
				continue
			}
		}
		dest, _ := portRange(s["dest"])
		if s["dest"] == "mapped" {
			dest = int(active[s.get("mapping", s.id())].mapped.Port())
			if dest == 0 {
				continue
			}
		}
		for port := first; port <= last; port++ {
			if targets, pooled := r.pools[s.id()]; pooled {
				for i, addr := range targets {
					r.addPortTarget(&b, s, w, port, dest+port-first, addr.String(), i+1)
				}
			} else {
				r.addPortTarget(&b, s, w, port, dest+port-first, s["target"], 0)
			}
		}
	}
	return b.String()
}

func (r *routeGroup) addPortTarget(b *strings.Builder, s section, w uplink, port, dest int, target string, slot int) {
	proto := s["proto"]
	key := fmt.Sprintf("%q . %s", w.device, w.addr)
	if s["nat46"] == "1" {
		if r.crossErr != nil || r.cross == nil {
			return
		}
		r.translatedEntries(b, proto, target, port, dest, slot)
		if slot > 1 {
			return
		}
		slot = 0
		target, dest = r.cross.dst, port
	}
	if target == "web" || target == "local" {
		target = w.addr.String()
		// Local services already use the selected WAN from ruleUplink. Only
		// a Web entry can select a separate router IPv6 as its destination.
		if name := s["lookup"]; s[".type"] == "forward" && s["target"] == "web" && name != "" {
			addr := r.lookups[name].publicIPv6()
			if !addr.IsValid() {
				return
			}
			target = addr.String()
			key = fmt.Sprintf("%q . %s", w.device, target)
		}
		fmt.Fprintf(b, "add element inet fw4 %sweb { %s . %d . %s . %d }\n", r.prefix, key, port, target, dest)
		if dest == port {
			return
		}
	} else {
		r.addLimitEntries(b, s, w, port, target, dest)
		fmt.Fprintf(b, "add element inet fw4 %spass_%s { %s . %d . %s . %d }\n", r.prefix, proto, key, port, target, dest)
		if r.family == ipv6 {
			fmt.Fprintf(b, "add element inet fw4 %sreply_%s { %s . %d . %s . %d }\n", r.prefix, proto, w.addr, port, target, dest)
		}
	}
	name := r.prefix + proto
	if slot > 0 {
		name = r.poolMap(proto, slot)
	}
	fmt.Fprintf(b, "add element inet fw4 %s { %s . %d : %s . %d }\n", name, key, port, target, dest)
}
func applyNFT(ctx context.Context, batch string) (string, error) {
	cmd := exec.CommandContext(ctx, "nft", "-t", "-a", "-f", "-")
	cmd.Stdin = strings.NewReader(batch)
	out, err := cmd.CombinedOutput()
	if err != nil {
		message := strings.SplitN(string(out), "\n", 2)[0]
		if match := regexp.MustCompile("/dev/stdin:([0-9]+):").FindStringSubmatch(message); match != nil {
			if line, lineErr := strconv.Atoi(match[1]); lineErr == nil {
				lines := strings.Split(batch, "\n")
				if line > 0 && line <= len(lines) {
					message += " · " + strings.TrimSpace(lines[line-1])
				}
			}
		}
		return "", fmt.Errorf("nft: %w (%s)", err, message)
	}
	return string(out), nil
}

func (r *routeGroup) hooksPresent(rules string) bool {
	for _, h := range r.hooks {
		chain := chainRules(rules, h.chain)
		if h.chain == offloadChain && !flowEntry.MatchString(chain) {
			continue
		}
		if !h.attached(chain) {
			return false
		}
	}
	return true
}
func withFW4Lock(ctx context.Context, action func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lock, err := os.OpenFile("/var/run/fw4.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return action(ctx)
}

const inspectFW4 = "list table inet fw4\n"

// fw4 reload flushes rules but retains named sets and their element timeouts.
// Reattach only the hooks in that transaction. Never replay WAN or STUN data.
func writeIncludes(dir, family string, hooks []hook) error {
	path := dir + "/fw4-" + family
	if len(hooks) == 0 {
		return os.RemoveAll(path)
	}
	stage, err := os.MkdirTemp(dir, ".fw4-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	files := make(map[string]string)
	for _, h := range hooks {
		files["table"] += h.kind + " " + h.definition()
		name := h.chain
		if h.beforeMasquerade() {
			name = "srcnat-pre"
		}
		files[name] += h.rule + "\n"
	}
	for name, data := range files {
		if err := os.WriteFile(stage+"/"+name+".nft", []byte(data), 0600); err != nil {
			return err
		}
	}
	// The caller holds fw4.lock through the entire replacement.
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	return os.Rename(stage, path)
}

func (r *routeGroup) updateIncludes(hooks []hook) {
	// Each group has a fixed list, with optional fallback to fewer hooks.
	if len(hooks) != 0 && slices.Equal(r.includedHooks, hooks) {
		return
	}
	if err := writeIncludes(runDir, r.family, hooks); err != nil {
		log.Printf("%s fw4 重载规则写入失败: %v", r.family, err)
		return
	}
	r.includedHooks = hooks
}

func (r *routeGroup) syncFirewall(ctx context.Context, batch string) error {
	return withFW4Lock(ctx, func(ctx context.Context) error {
		if err := r.applyEntries(ctx, batch); err != nil {
			return err
		}
		r.updateIncludes(r.hooks)
		return nil
	})
}

// A firmware can support DNAT but lack one of the translation chains. Retry
// the original family alone, removing any previous translation hooks atomically.
func (r *routeGroup) syncRoutes(ctx context.Context, wan uplink, active map[string]observation) error {
	if r.needsTranslation(wan, active) {
		r.crossErr = r.cross.ensure(ctx)
	}
	err := r.syncFirewall(ctx, r.entries(wan, active))
	if err == nil || r.cross == nil || ctx.Err() != nil {
		return err
	}
	base := routeGroup{family: r.family, prefix: r.prefix, routes: r.routes, pools: r.pools, hooks: r.hooks[:r.baseHooks], lookups: r.lookups, directWAN: r.directWAN, bindSource: r.bindSource, blockedDevices: r.blockedDevices}
	base.connLimitMissing = r.connLimitMissing
	base.stunFilters = r.stunFilters
	if fallbackErr := r.syncFallback(ctx, wan, active, &base, r.hooks[r.baseHooks:]); fallbackErr != nil {
		return fallbackErr
	}
	r.crossErr = err
	return nil
}

func (r *routeGroup) syncFallback(ctx context.Context, wan uplink, active map[string]observation, base *routeGroup, omitted []hook) error {
	extra := routeGroup{hooks: omitted}
	return withFW4Lock(ctx, func(ctx context.Context) error {
		rules, err := applyNFT(ctx, inspectFW4)
		if err != nil {
			return err
		}
		setup, err := base.installHooks(rules)
		if err != nil {
			return err
		}
		rules, err = applyNFT(ctx, extra.removalBatch(rules)+setup+base.entries(wan, active)+inspectFW4)
		if err == nil {
			r.rateOffloadNote = base.offloadNote(rules)
			r.updateIncludes(base.hooks)
		}
		return err
	})
}

func (r *routeGroup) applyEntries(ctx context.Context, batch string) error {
	// Check hook references in the same invocation as the refresh. -t omits set contents.
	rules, err := applyNFT(ctx, batch+inspectFW4)
	if err == nil && r.hooksPresent(rules) {
		r.rateOffloadNote = r.offloadNote(rules)
		return nil
	}
	if err != nil {
		rules, err = applyNFT(ctx, inspectFW4)
		if err != nil {
			return err
		}
	}
	setup, err := r.installHooks(rules)
	if err != nil {
		return err
	}
	if _, err = applyNFT(ctx, setup+batch); err != nil {
		return err
	}
	rules, err = applyNFT(ctx, inspectFW4)
	if err != nil {
		return err
	}
	if !r.hooksPresent(rules) {
		return fmt.Errorf("fw4 钩子安装失败")
	}
	r.rateOffloadNote = r.offloadNote(rules)
	return nil
}

// A stop may race a firewall reload. Only remove this family's existing
// references and objects, without creating anything in the new table.
func (r *routeGroup) removalBatch(rules string) string {
	var refs, objects strings.Builder
	for _, h := range r.hooks {
		_, body, found := strings.Cut(rules, "\n\t"+h.kind+" "+h.name+" {")
		if !found {
			continue
		}
		body, _, _ = strings.Cut(body, "\n\t}")
		_, definition, _ := strings.Cut(body, "\n\t\ttype ")
		dataType, _, _ := strings.Cut(definition, "\n")
		if dataType != h.dataType {
			continue // Another application owns a different object with this name.
		}
		h.detach(&refs, chainRules(rules, h.chain))
		fmt.Fprintf(&objects, "delete %s inet fw4 %s\n", h.kind, h.name)
	}
	return refs.String() + objects.String()
}

func (r *routeGroup) removeRoutes() error {
	err := withFW4Lock(context.Background(), func(ctx context.Context) error {
		includeErr := writeIncludes(runDir, r.family, nil)
		rules, err := applyNFT(ctx, inspectFW4)
		if err != nil {
			// A stopped firewall has no table. Preserve other nft errors.
			tables, listErr := applyNFT(ctx, "list tables inet\n")
			if listErr == nil && !strings.Contains(tables, "table inet fw4\n") {
				return includeErr
			}
			return errors.Join(includeErr, err)
		}
		r.recoverLimitHooks(rules)
		if batch := r.removalBatch(rules); batch != "" {
			_, err = applyNFT(ctx, batch)
		}
		return errors.Join(includeErr, err)
	})
	if r.cross != nil {
		err = errors.Join(err, r.cross.remove())
	}
	return err
}

func notify(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

type bindingState struct {
	link             uplink
	lease            atomic.Pointer[leaseStatus]
	stop             func()
	last             netip.AddrPort
	replies, changes uint64
	rewriteFailed    bool
}

// Only restart the socket whose device or address changed. The event's
// cancellation channel invalidates buffered replies from its retired socket.
func (r *routeGroup) refreshBindings(wan uplink, active map[string]observation) {
	for _, s := range r.routes {
		if s[".type"] != "stun" {
			continue
		}
		state := r.bindings[s.id()]
		if state == nil {
			state = new(bindingState)
			r.bindings[s.id()] = state
		}
		link := r.ruleUplink(s, wan)
		if link == state.link {
			continue
		}
		if state.stop != nil {
			state.stop()
			state.stop = nil
		}
		delete(active, s.id())
		state.lease.Store(nil)
		state.rewriteFailed = false
		state.link = link
	}
}

func (r *routeGroup) startBindings(parent context.Context, events chan<- bindingEvent, firewallReady bool) {
	for _, s := range r.routes {
		if r.missingLimit(s) {
			continue
		}
		state := r.bindings[s.id()]
		if state == nil || state.stop != nil || !state.link.addr.IsValid() {
			continue
		}
		// Install the source exception before the first packet creates a NAT entry.
		if firewallReady || s["lookup"] == "" && s["rewrite_source"] != "1" {
			link := state.link
			ctx, cancel := context.WithCancel(parent)
			done := make(chan struct{})
			go func() {
				defer close(done)
				if s["upnp_url"] != "" || s["natpmp_gateway"] != "" {
					var lease sync.WaitGroup
					lease.Go(func() { s.maintainLease(ctx, link, state, r.refresh) })
					defer lease.Wait()
				}
				maintainBinding(ctx, s, link, events)
			}()
			state.stop = func() { cancel(); <-done }
		}
	}
}

var sharedIPv4 = netip.MustParsePrefix("100.64.0.0/10")

func addressScope(addr netip.Addr) string {
	switch {
	case sharedIPv4.Contains(addr):
		return "共享地址（CGNAT）"
	case addr.Is4() && addr.IsPrivate():
		return "私有 IPv4 地址"
	case addr.Is6() && addr.IsPrivate():
		return "IPv6 唯一本地地址（ULA）"
	}
	return ""
}

func (r *routeGroup) report(wan uplink, active map[string]observation, err error, changed chan struct{}) {
	label := "IPv4"
	if r.family == ipv6 {
		label = "IPv6"
	}
	status := wan.device + " · 内核规则已同步"
	if !wan.addr.IsValid() {
		status = "等待接口 " + r.wan + " 获取地址"
	}
	if err != nil {
		status = "规则更新失败 · " + err.Error()
	}
	scope := addressScope(wan.addr)
	forward := "内核转发已启用"
	switch {
	case scope != "" && wan.addr.Is4():
		forward = "内核转发已启用 · 公网入站需上游端口映射"
	case scope != "":
		forward = "内核转发已启用 · 公网入站需可路由的 IPv6 地址"
	}
	notes := make(map[string]string, len(r.routes))
	mappings := make(map[string]netip.AddrPort, len(active))
	var links map[string]uplink
	forwards := make(map[string]netip.AddrPort)
	for _, s := range r.routes {
		link := r.ruleUplink(s, wan)
		custom := s.usesWANLookup()
		var zoneBlocked bool
		if custom {
			name, _, _ := strings.Cut(s["lookup"], " | ")
			zoneBlocked = r.blockedDevices[r.lookups[name].Device]
			if links == nil {
				links = make(map[string]uplink)
			}
			links[s.id()] = link
		}
		note := forward
		pool, pooled := r.pools[s.id()]
		switch {
		case err != nil:
			note = "等待 fw4 同步"
		case r.missingLimit(s):
			note = "此规则已暂停 · 内核无法使用 nft ct count，请核对 nft_connlimit 后重启轻渡"
		case r.advancedErr != nil && (pooled || s.hasLimits()):
			note = "高级转发暂停 · " + r.advancedErr.Error()
		case pooled && len(pool) == 0:
			note = "等待目标域名解析到合格的同族地址"
		case s.direct6():
			endpoint, reason := r.directEndpoint(s, active)
			note = reason
			if endpoint.IsValid() {
				forwards[s.id()] = endpoint
				note = endpoint.String() + " · IPv6 已放行"
			}
		case zoneBlocked:
			note = "等待出口加入 fw4 的 wan 区域"
		case custom && !link.addr.IsValid():
			note = "等待接口地址 · " + s["lookup"]
		case !link.addr.IsValid():
			note = status
		case s["nat46"] == "1" && r.crossErr != nil:
			note = "内核跨族停用 · " + r.crossErr.Error()
			status = "跨族转发未就绪 · " + r.crossErr.Error()
		case s.followsPort() && !active[s["mapping"]].mapped.IsValid():
			note = "等待 STUN 映射 · " + s["mapping"]
		case s[".type"] == "stun":
			note = "等待 STUN 响应"
			if state := r.bindings[s.id()]; state != nil && state.rewriteFailed {
				note = errSourceRewrite.Error()
			}
			if mapped := active[s.id()].mapped; mapped.IsValid() {
				mappings[s.id()] = mapped
				note = mapped.String() + " · 已取得映射"
				if scope := addressScope(mapped.Addr()); scope != "" {
					note += " · " + scope
				}
				if s.mappingOnly() {
					note += " · 仅打洞"
				}
				if s["rewrite_source"] == "1" {
					note += " · 本机直达 TCP " + s["dest"]
				}
				if s.followsPort() {
					note += fmt.Sprintf(" · 目标端口 %d（跟随 %s）", active[s["mapping"]].mapped.Port(), s["mapping"])
				}
				if server := active[s.id()].server; server > 0 {
					note += fmt.Sprintf(" · 第 %d 个 STUN 服务器", server)
				}
			}
		case !custom && s["lookup"] != "" && !r.lookups[s["lookup"]].publicIPv6().IsValid():
			note = "等待接口 " + s["lookup"] + " 获取公网 IPv6"
		default:
			addr := link.addr
			if name := s["lookup"]; name != "" && !custom {
				addr = r.lookups[name].publicIPv6()
				note = addr.String() + " · 内核转发已启用"
			}
			if s["dest"] == "mapped" {
				note = fmt.Sprintf("目标端口 %d · %s", active[s["mapping"]].mapped.Port(), forward)
			}
			first, _ := portRange(s["port"])
			forwards[s.id()] = netip.AddrPortFrom(addr, uint16(first))
			if s.webAccess() {
				note = forwards[s.id()].String() + " · Web 外网访问已放行"
			} else if s["target"] == "local" && s["port"] == s["dest"] {
				note = addr.String() + " · 本机服务已放行"
			}
		}
		if pooled && len(pool) > 0 {
			note += fmt.Sprintf(" · 目标 %d 个", len(pool))
		}
		if state := r.bindings[s.id()]; state != nil {
			note += fmt.Sprintf(" · 应答 %d · 映射变化 %d", state.replies, state.changes)
			if lease := state.lease.Load(); lease != nil {
				if lease.port == 0 || !time.Now().Before(lease.until) {
					note += " · " + lease.label + " 租约未确认"
				} else {
					note += fmt.Sprintf(" · %s 上游租约端口 %d", lease.label, lease.port)
				}
			}
		}
		if s["nat46"] == "1" && err == nil && r.crossErr == nil && link.addr.IsValid() {
			note += " · " + r.cross.device
		}
		if s.hasRateLimit() && (forwards[s.id()].IsValid() || mappings[s.id()].IsValid()) {
			note += r.rateOffloadNote
		}
		notes[s.id()] = note
	}
	if scope != "" {
		status += " · WAN 使用" + scope
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status, r.notes = label+" · "+status, notes
	changedMapping := !maps.Equal(r.mappings, mappings) || !maps.Equal(r.forwardTargets, forwards)
	r.reportedWAN, r.forwardTargets = wan, forwards
	r.reportedLinks = links
	r.reportedPools = r.pools
	for name, old := range r.mappings {
		if !mappings[name].IsValid() {
			r.history.add(name, "映射已撤下")
		} else if mappings[name] != old {
			r.history.add(name, "映射已变化")
		}
	}
	for name := range mappings {
		if !r.mappings[name].IsValid() {
			r.history.add(name, "映射已建立")
		}
	}
	r.mappings = mappings
	r.syncCheckTargets()
	if changedMapping {
		notify(changed)
	}
}

func (r *routeGroup) setChecks(checks []*publicCheck) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks = checks
	r.syncCheckTargets()
}

// The mapping and uplink come from the same completed firewall transaction.
func (r *routeGroup) syncCheckTargets() {
	for _, check := range r.checks {
		rule := check.rule
		endpoint := r.mappings[rule.id()]
		var backendPort uint16
		if rule[".type"] == "forward" {
			endpoint = r.forwardTargets[rule.id()]
		}
		if rule.followsPort() {
			backendPort = r.mappings[rule["mapping"]].Port()
		}
		link, ok := r.reportedLinks[rule.id()]
		if !ok {
			link = r.reportedWAN
		}
		check.setTarget(link, endpoint, backendPort)
	}
}

func (r *routeGroup) start(changed chan struct{}) {
	if r.done != nil {
		return // Unchanged routing configuration was handed over on a Web reload.
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.checkConnectionLimit(ctx)
	r.cancel, r.done = cancel, make(chan struct{})
	go func() {
		defer close(r.done)
		r.runNetwork(ctx, changed)
	}()
}

func (r *routeGroup) recordBinding(active map[string]observation, event bindingEvent) bool {
	select {
	case <-event.done:
		return false
	default:
	}
	update := event.observation
	previous := active[update.name]
	state := r.bindings[update.name]
	failureChanged := state.rewriteFailed != event.rewriteFailed
	state.rewriteFailed = event.rewriteFailed
	if update.mapped.IsValid() {
		state.replies++
		if state.last.IsValid() && state.last != update.mapped {
			state.changes++
		}
		state.last = update.mapped
		active[update.name] = update
	} else {
		delete(active, update.name)
	}
	return failureChanged || previous.mapped != update.mapped || previous.server != update.server
}

// Resolve the effective device zone, including dynamic interfaces. Cache
// successful lookups only for the lifetime of the current fw4 ruleset.
func (r *routeGroup) checkBindingZones(ctx context.Context) {
	for _, rule := range r.routes {
		if !rule.usesWANLookup() {
			continue
		}
		name, _, _ := strings.Cut(rule["lookup"], " | ")
		device := r.lookups[name].Device
		if _, known := r.blockedDevices[device]; known || device == "" {
			continue
		}
		run, cancel := context.WithTimeout(ctx, 2*time.Second)
		zone, err := exec.CommandContext(run, "fw4", "-q", "device", device).Output()
		cancel()
		r.blockedDevices[device] = err != nil || strings.TrimSpace(string(zone)) != "wan"
	}
}

func (r *routeGroup) runNetwork(ctx context.Context, changed chan struct{}) {
	poolUpdates := r.resolvePools(ctx)
	r.bindings = make(map[string]*bindingState)
	events := make(chan bindingEvent, len(r.routes))
	defer func() {
		for _, state := range r.bindings {
			if state.stop != nil {
				state.stop()
			}
		}
	}()
	active := map[string]observation{}
	var fwState os.FileInfo
	if r.bindSource {
		r.blockedDevices = make(map[string]bool)
	}
	for ctx.Err() == nil {
		status := readInterface(ctx, r.wan)
		wan := status.uplink(r.family == ipv6)
		for name := range r.lookups {
			if name == r.wan {
				r.lookups[name] = status
			} else {
				r.lookups[name] = readInterface(ctx, name)
			}
		}
		if r.bindSource {
			current, _ := os.Stat("/var/run/fw4.state")
			if current == nil || fwState == nil || !os.SameFile(fwState, current) || current.ModTime() != fwState.ModTime() {
				clear(r.blockedDevices)
				fwState = current
			} else {
				for device, blocked := range r.blockedDevices {
					if blocked {
						delete(r.blockedDevices, device)
					}
				}
			}
			r.checkBindingZones(ctx)
		}
		r.refreshBindings(wan, active)
		// Coalesce replies that arrived during ubus/nft work into one transaction.
		// This goroutine is the only reader. A snapshot bounds work under churn.
		for range len(events) {
			r.recordBinding(active, <-events)
		}
		next := time.Now().Add(firewallRefreshInterval)
		for name, last := range active {
			expires := last.at.Add(bindingLifetime)
			if !expires.After(time.Now()) {
				delete(active, name)
			} else if expires.Before(next) {
				next = expires
			}
		}
		r.advancedErr = nil
		err := r.syncRoutes(ctx, wan, active)
		if err != nil && ctx.Err() == nil && r.hasForwardOptions() {
			r.advancedErr = err
			err = r.syncStandardRoutes(ctx, wan, active)
		}
		if ctx.Err() != nil {
			return
		}
		r.startBindings(ctx, events, err == nil)
		r.report(wan, active, err, changed)
		delay := time.Until(next)
		if err != nil {
			delay = min(delay, 3*time.Second)
		}
		timer := time.NewTimer(delay)
	wait:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				break wait
			case <-r.refresh:
				break wait
			case pools := <-poolUpdates:
				r.pools = pools
				break wait
			case update := <-events:
				if r.recordBinding(active, update) {
					break wait
				}
			}
		}
		timer.Stop()
	}
}
