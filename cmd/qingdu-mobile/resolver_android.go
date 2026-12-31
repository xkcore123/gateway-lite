//go:build android && cgo

package main

/*
#cgo LDFLAGS: -landroid
#include <android/multinetwork.h>
#include <poll.h>
#include <errno.h>

static int wait_dns(int fd) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int ready = poll(&p, 1, 100);
    return ready < 0 && errno == EINTR ? 0 : ready;
}
*/
import "C"

import (
	"context"
	"errors"
	"flag"
	"net"
	"net/netip"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/dns/dnsmessage"
)

var physical = flag.Bool("physical", false, "KernelSU 模块使用 Android 默认物理网络，防止回到 VPN")

var uplink struct {
	sync.Mutex
	handle  C.net_handle_t
	checked time.Time
	err     error
}

// Only the root module requests this binding. Both simultaneous system DNS
// queries and all new sockets in a burst share one connectivity snapshot.
func networkHandle(ctx context.Context, stale C.net_handle_t) (C.net_handle_t, error) {
	if !*physical {
		return C.NETWORK_UNSPECIFIED, nil
	}
	uplink.Lock()
	defer uplink.Unlock()
	age := time.Since(uplink.checked)
	if uplink.handle != 0 && uplink.handle != stale && age < 15*time.Second {
		return uplink.handle, nil
	}
	if uplink.err != nil && age < time.Second {
		return 0, uplink.err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/system/bin/dumpsys", "connectivity").Output()
	var handle uint64
	if err == nil {
		handle, err = defaultNetworkHandle(string(output))
	}
	uplink.handle, uplink.checked, uplink.err = C.net_handle_t(handle), time.Now(), err
	return uplink.handle, err
}

func newDialer() *net.Dialer {
	d := &net.Dialer{}
	if *physical {
		d.ControlContext = bindUplink
	}
	return d
}

func bindUplink(ctx context.Context, _, _ string, socket syscall.RawConn) error {
	var stale C.net_handle_t
	var bindErr error
	for range 2 {
		handle, err := networkHandle(ctx, stale)
		if err != nil {
			return err
		}
		if err := socket.Control(func(fd uintptr) {
			rc, errno := C.android_setsocknetwork(handle, C.int(fd))
			bindErr = nil
			if rc != 0 {
				bindErr = errno
			}
		}); err != nil {
			return err
		}
		if bindErr == nil {
			return nil
		}
		// A Wi-Fi/mobile switch can invalidate an otherwise fresh handle.
		stale = handle
	}
	return bindErr
}

// Query these two DDNS records directly through the Android resolver. Even a
// custom net.Resolver.Dial makes Go load the entire system hosts file on AAAA.
type androidResolver struct{}

func systemResolver() androidResolver { return androidResolver{} }

func (androidResolver) LookupNetIP(ctx context.Context, network, name string) ([]netip.Addr, error) {
	if network != "ip6" {
		return nil, net.UnknownNetworkError(network)
	}
	answer, err := androidQuery(ctx, name, dnsmessage.TypeAAAA)
	return answer.ipv6, err
}

func (androidResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	answer, err := androidQuery(ctx, name, dnsmessage.TypeTXT)
	return answer.txt, err
}

func androidQuery(ctx context.Context, name string, kind dnsmessage.Type) (dnsAnswer, error) {
	handle, err := networkHandle(ctx, 0)
	if err != nil {
		return dnsAnswer{}, err
	}
	host := C.CString(name)
	defer C.free(unsafe.Pointer(host))
	fd := C.android_res_nquery(handle, host, C.int(dnsmessage.ClassINET), C.int(kind), 0)
	if fd < 0 {
		return dnsAnswer{}, syscall.Errno(-fd)
	}
	for ctx.Err() == nil {
		ready := C.wait_dns(fd)
		if ready < 0 {
			break
		}
		if ready == 0 {
			continue
		}
		var rcode C.int
		answer := make([]byte, 65535)
		// nresult closes the descriptor on both success and failure.
		n := C.android_res_nresult(fd, &rcode, (*C.uint8_t)(&answer[0]), 65535)
		if n < 0 {
			return dnsAnswer{}, syscall.Errno(-n)
		}
		return decodeAnswer(answer[:n], name, kind)
	}
	C.android_res_cancel(fd)
	if err := ctx.Err(); err != nil {
		return dnsAnswer{}, err
	}
	return dnsAnswer{}, errors.New("Android DNS 查询失败")
}
