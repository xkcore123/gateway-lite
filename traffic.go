package main

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Match both sides of the first conntrack entry. STUN's public endpoint
// belongs to the upstream NAT and is not the original destination here.
type flowKey struct {
	proto            string
	ingress, backend netip.AddrPort
}

type flowCounts struct {
	entries      int
	in, out      uint64
	missingBytes bool
}

func (r *routeGroup) trafficKeys(keys map[flowKey]string, counts map[string]flowCounts) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, s := range r.routes {
		if s.mappingOnly() {
			continue
		}
		first, last := s.ingressPorts()
		entry := r.forwardTargets[s.id()]
		if s[".type"] == "stun" && r.mappings[s.id()].IsValid() {
			link := r.reportedWAN
			if s["lookup"] != "" {
				link = r.reportedLinks[s.id()]
			}
			entry = netip.AddrPortFrom(link.addr, uint16(first))
		}
		if !entry.IsValid() {
			continue
		}
		target, _ := netip.ParseAddr(s["target"])
		dest, _ := portRange(s["dest"])
		if s["dest"] == "mapped" {
			dest = int(r.mappings[s.get("mapping", s.id())].Port())
		}
		switch {
		case s.direct6():
			target, dest = entry.Addr(), int(entry.Port())
		case s["nat46"] == "1":
			target, dest = netip.MustParseAddr(r.cross.dst), first
		case s["target"] == "local" || s["target"] == "web":
			target = entry.Addr()
		}
		counts[s.id()] = flowCounts{}
		targets := r.reportedPools[s.id()]
		if s["nat46"] == "1" || len(targets) == 0 {
			targets = []netip.Addr{target}
		}
		for offset := 0; offset <= last-first; offset++ {
			ingress := netip.AddrPortFrom(entry.Addr(), entry.Port()+uint16(offset))
			for _, backend := range targets {
				keys[flowKey{s["proto"], ingress, netip.AddrPortFrom(backend, uint16(dest+offset))}] = s.id()
			}
		}
	}
}

// Stream the table once, retaining aggregates only. Entries without kernel
// accounting still contribute to the connection count.
func countFlows(input io.Reader, keys map[flowKey]string, counts map[string]flowCounts) error {
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		var key flowKey
		var addr netip.Addr
		var bytes [2]uint64
		n := 0
		for field := range strings.FieldsSeq(scanner.Text()) {
			switch field {
			case "tcp", "udp":
				key.proto = field
			}
			name, value, ok := strings.Cut(field, "=")
			if !ok {
				continue
			}
			switch {
			case name == "dst" && !key.ingress.IsValid(), name == "src" && key.ingress.IsValid():
				addr, _ = netip.ParseAddr(value)
			case name == "dport" && !key.ingress.IsValid():
				port, _ := strconv.ParseUint(value, 10, 16)
				key.ingress = netip.AddrPortFrom(addr, uint16(port))
			case name == "sport" && key.ingress.IsValid():
				port, _ := strconv.ParseUint(value, 10, 16)
				key.backend = netip.AddrPortFrom(addr, uint16(port))
			case name == "bytes" && n < len(bytes):
				if b, err := strconv.ParseUint(value, 10, 64); err == nil {
					bytes[n] = b
					n++
				}
			}
		}
		if id, ok := keys[key]; ok {
			c := counts[id]
			c.entries++
			c.in += bytes[0]
			c.out += bytes[1]
			c.missingBytes = c.missingBytes || n != 2
			counts[id] = c
		}
	}
	return scanner.Err()
}

func (g *gateway) sampleTraffic() {
	defer g.sampling.Store(false)
	keys := make(map[flowKey]string)
	counts := make(map[string]flowCounts)
	for _, group := range g.routes {
		group.trafficKeys(keys, counts)
	}
	f, err := os.Open("/proc/net/nf_conntrack")
	if err == nil {
		err = countFlows(f, keys, counts)
		f.Close()
	}
	stamp := time.Now().Format("01-02 15:04:05")
	result := make(map[string]string, len(counts))
	for id, c := range counts {
		switch {
		case err != nil:
			result[id] = stamp + " · 无法读取内核连接表"
		case c.missingBytes:
			result[id] = fmt.Sprintf("%s · 跟踪 %d 条 · 字节计数缺失", stamp, c.entries)
		default:
			result[id] = fmt.Sprintf("%s · 跟踪 %d 条 · 入 %d B / 回 %d B", stamp, c.entries, c.in, c.out)
		}
	}
	g.mu.Lock()
	g.traffic = result
	g.mu.Unlock()
}
