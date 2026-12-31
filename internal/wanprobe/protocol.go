package wanprobe

import (
	"encoding/hex"
	"net/netip"
	"regexp"
	"strings"
)

const Version = "qingdu-probe/1"

const MaxMessage = 1024

const (
	Reachable = "reachable"
	NoReply   = "no_reply"
)

type Target struct {
	Protocol string         `json:"protocol"`
	Address  netip.AddrPort `json:"address"`
}

type Request struct {
	Version string `json:"version"`
	ID      string `json:"id"`
	Target
}

type Response struct {
	Request
	Result string `json:"result"`
}

func (r Request) Valid() bool {
	_, err := hex.DecodeString(r.ID)
	return r.Version == Version && len(r.ID) == 32 && err == nil &&
		(r.Protocol == "tcp" || r.Protocol == "udp") && r.Address.Port() != 0 && PublicAddr(r.Address.Addr())
}

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)

func ValidToken(token string) bool { return tokenPattern.MatchString(token) }

var globalIPv6 = netip.MustParsePrefix("2000::/3")

// Exclude local, shared, documentation and other special-purpose destinations.
var specialUse = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, text := range strings.Fields(`
		0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24
		198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4
		2001::/23 2001:db8::/32 2002::/16 3fff::/20
	`) {
		prefixes = append(prefixes, netip.MustParsePrefix(text))
	}
	return prefixes
}()

func PublicAddr(addr netip.Addr) bool {
	if addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() || addr.IsPrivate() ||
		(addr.Is6() && !globalIPv6.Contains(addr)) {
		return false
	}
	for _, prefix := range specialUse {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
