package main

import (
	"errors"
	"strconv"
	"strings"
)

// A VPN can be the default for the caller's UID while Android's system
// default is the underlying Wi-Fi or cellular network. Use the actual handle
// reported for that network. A netId by itself isn't an NDK network handle.
func defaultNetworkHandle(dump string) (uint64, error) {
	missing := errors.New("无法确定 Android 默认物理网络")
	_, rest, ok := strings.Cut(dump, "Active default network:")
	if !ok {
		return 0, missing
	}
	id, _, _ := strings.Cut(rest, "\n")
	id = strings.TrimSpace(id)
	if n, err := strconv.ParseUint(id, 10, 32); err != nil || n == 0 {
		return 0, missing
	}
	prefix := "NetworkAgentInfo{network{" + id + "}"
	for line := range strings.SplitSeq(dump, "\n") {
		info, match := strings.CutPrefix(strings.TrimSpace(line), prefix)
		if !match {
			continue
		}
		if !strings.Contains(info, "ni{WIFI ") && !strings.Contains(info, "ni{MOBILE[") &&
			!strings.Contains(info, "ni{MOBILE ") && !strings.Contains(info, "ni{ETHERNET ") {
			return 0, missing
		}
		value, ok := strings.CutPrefix(strings.TrimSpace(info), "handle{")
		raw, _, closed := strings.Cut(value, "}")
		if handle, err := strconv.ParseUint(raw, 10, 64); ok && closed && err == nil && handle != 0 {
			return handle, nil
		}
		return 0, missing
	}
	return 0, missing
}
