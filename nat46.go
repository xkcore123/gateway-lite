package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const natControl = "/proc/net/nat46/control"

// The kernel translates exactly one address pair per direction. Conntrack
// allocates source ports and keeps both legs reversible for arbitrary clients.
type translation struct {
	device, family                         string
	src, dst, translatedSrc, translatedDst string
	v4Local, v4Remote, v6Local, v6Remote   string
}

func translationFor(family string) *translation {
	// On little-endian AX6 firmware, nat46's MAP-T csum_ipv4_unmagic
	// truncates the address sum before folding. Keep each pair below 0x10000.
	if family == ipv4 {
		t := &translation{device: "qd46", family: ipv6, v4Local: "192.0.2.121", v4Remote: "192.0.2.122", v6Local: "fd46:7164:1::1", v6Remote: "fd46:7164:1::2"}
		t.src, t.dst, t.translatedSrc, t.translatedDst = t.v4Local, t.v4Remote, t.v6Local, t.v6Remote
		return t
	}
	t := &translation{device: "qd64", family: ipv4, v4Local: "192.0.2.123", v4Remote: "192.0.2.124", v6Local: "fd46:7164:2::1", v6Remote: "fd46:7164:2::2"}
	t.src, t.dst, t.translatedSrc, t.translatedDst = t.v6Remote, t.v6Local, t.v4Remote, t.v4Local
	return t
}

// The control file is shared with other MAP-T / NAT46 applications.
var natMu sync.Mutex

func natCommand(command string) error {
	f, err := os.OpenFile(natControl, os.O_WRONLY, 0)
	if err != nil {
		return errors.New("内核 nat46 接口不可用，请检查固件模块")
	}
	defer f.Close()
	_, err = f.WriteString(command + "\n")
	return err
}
func (t *translation) marker() string { return "/tmp/run/qingdu/" + t.device + ".index" }
func (t *translation) owns(dev *net.Interface) bool {
	b, err := os.ReadFile(t.marker())
	return err == nil && string(b) == strconv.Itoa(dev.Index)
}

// A module unload drops the interface and its routes, but not our index file.
func (t *translation) forget() error {
	err := os.Remove(t.marker())
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (t *translation) remove() error {
	natMu.Lock()
	defer natMu.Unlock()
	dev, err := net.InterfaceByName(t.device)
	if err != nil {
		if _, e := os.Stat("/sys/class/net/" + t.device); os.IsNotExist(e) {
			return t.forget()
		}
		return err
	}
	if !t.owns(dev) {
		return t.forget()
	}
	return t.deleteDevice()
}

func (t *translation) deleteDevice() error {
	if err := natCommand("del " + t.device); err != nil {
		return err
	}
	if _, err := os.Stat("/sys/class/net/" + t.device); !os.IsNotExist(err) {
		return errors.New("nat46 未释放接口")
	}
	return t.forget()
}

func (t *translation) ensure(parent context.Context) (err error) {
	natMu.Lock()
	defer natMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	dev, lookupErr := net.InterfaceByName(t.device)
	if lookupErr == nil {
		if !t.owns(dev) {
			return fmt.Errorf("接口 %s 已被占用", t.device)
		}
	} else {
		if _, e := os.Stat("/sys/class/net/" + t.device); !os.IsNotExist(e) {
			return fmt.Errorf("无法确认接口 %s 是否空闲", t.device)
		}
		if err = natCommand("add " + t.device); err != nil {
			return err
		}
		dev, err = net.InterfaceByName(t.device)
		if err != nil {
			return errors.New("创建 nat46 接口失败")
		}
		defer func() {
			if err == nil {
				return
			}
			if current, e := net.InterfaceByName(t.device); e == nil && current.Index == dev.Index {
				err = errors.Join(err, t.deleteDevice())
			}
		}()
		cfg := fmt.Sprintf("config %s local.style NONE local.v4 %s/32 local.v6 %s/128 remote.style NONE remote.v4 %s/32 remote.v6 %s/128", t.device, t.v4Local, t.v6Local, t.v4Remote, t.v6Remote)
		if err = natCommand(cfg); err != nil {
			return err
		}
		if err = atomicWrite(t.marker(), []byte(strconv.Itoa(dev.Index))); err != nil {
			return err
		}
	}
	if dev.Flags&net.FlagUp == 0 {
		if err = exec.CommandContext(ctx, "ip", "link", "set", "dev", t.device, "up").Run(); err != nil {
			return errors.New("启用 nat46 接口失败，请检查 ip 命令")
		}
	}
	// Host routes disappear automatically with the device. Never replace a route.
	for _, route := range []struct{ af, prefix string }{{"-4", t.v4Remote + "/32"}, {"-6", t.v6Local + "/128"}} {
		out, e := exec.CommandContext(ctx, "ip", route.af, "route", "show", route.prefix).Output()
		if e != nil {
			return errors.New("读取转换路由失败")
		}
		if len(out) == 0 {
			if e = exec.CommandContext(ctx, "ip", route.af, "route", "add", route.prefix, "dev", t.device).Run(); e != nil {
				return errors.New("添加转换路由失败")
			}
		} else if !routeOwnedBy(string(out), t.device) {
			return fmt.Errorf("转换路由 %s 已被占用", route.prefix)
		}
	}
	return nil
}

func routeOwnedBy(routes, device string) bool {
	for line := range strings.SplitSeq(strings.TrimSpace(routes), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "dev" || fields[2] != device {
			return false
		}
	}
	return true
}

func (r *routeGroup) addTranslationHooks() {
	t := r.cross
	first, second := "ip", "ip6"
	if r.family == ipv6 {
		first, second = second, first
	}
	name := r.prefix + "x_"
	// The second DNAT uses the original ingress port as a stable rule key.
	// Each translated input is pinned to this device and its exact peer pair.
	for _, proto := range []string{"tcp", "udp"} {
		match := fmt.Sprintf("iifname %q meta nfproto %s meta l4proto %s %s saddr %s ", t.device, t.family, proto, second, t.translatedSrc)
		key := t.family + "_addr . inet_service"
		if len(r.crossPools) > 0 {
			for slot := maxPoolTargets; slot > 1; slot-- {
				pool := fmt.Sprintf("%s%s_%d", name, proto, slot)
				rule := fmt.Sprintf("%snumgen random mod %d == 0 dnat %s to %s daddr . %s dport map @%s", match, slot, second, second, proto, pool)
				r.hooks = append(r.hooks, hook{"map", pool, key + " : " + key, "dstnat", rule})
			}
		}
		dnat := fmt.Sprintf("dnat %s to %s daddr . %s dport map @%s%s", second, second, proto, name, proto)
		pass := fmt.Sprintf("ct status dnat ct original %s daddr . ct original proto-dst . %s daddr . %s dport @%spass_%s counter accept", second, second, proto, name, proto)
		r.hooks = append(r.hooks, hook{"map", name + proto, key + " : " + key, "dstnat", match + dnat}, hook{"set", name + "pass_" + proto, key + " . " + key, "forward", match + pass})
	}
	// nat46 can emit a computed zero on its IPv6 leg (the reply for qd64).
	// Encode it as all ones before conntrack/NAT updates the checksum (RFC 8200 §8.1).
	checksum := fmt.Sprintf("iifname @%scsum ip6 saddr %s ip6 daddr %s udp checksum 0 counter udp checksum set 0xffff", name, t.v6Local, t.v6Remote)
	r.hooks = append(r.hooks,
		hook{"set", name + "csum", "ifname", "raw_prerouting", checksum},
		hook{"set", name + "snat", "ifname", "srcnat", fmt.Sprintf("oifname @%ssnat %s daddr %s ct status dnat counter snat %s to %s", name, first, t.dst, first, t.src)},
		hook{"set", name + "masq", "ifname", "srcnat", fmt.Sprintf("iifname @%smasq %s saddr %s ct status dnat counter masquerade", name, second, t.translatedSrc)},
		hook{"set", name + "mss", "ifname", "mangle_forward", fmt.Sprintf("oifname @%smss tcp flags syn tcp option maxseg size > 1400 tcp option maxseg size set 1400", name)},
	)
}

func (r *routeGroup) translatedEntries(b *strings.Builder, proto, target string, port, dest, slot int) {
	name := r.prefix + "x_"
	key := fmt.Sprintf("%s . %d", r.cross.translatedDst, port)
	pool := name + proto
	if slot > 1 {
		pool = fmt.Sprintf("%s_%d", pool, slot)
	}
	fmt.Fprintf(b, "add element inet fw4 %s { %s : %s . %d }\n", pool, key, target, dest)
	fmt.Fprintf(b, "add element inet fw4 %spass_%s { %s . %s . %d }\n", name, proto, key, target, dest)
}
