package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

type options struct {
	host, txt, dns, tlsName        string
	port, listen, listen4, listen6 int
	interval                       time.Duration
}

func (o *options) register(fs *flag.FlagSet) {
	fs.StringVar(&o.host, "host", o.host, "目标服务公网 IPv6 的 AAAA 域名")
	fs.StringVar(&o.txt, "txt", o.txt, "关联 TCP STUN 映射的 TXT 域名，默认同 -host")
	fs.StringVar(&o.dns, "dns", o.dns, "可信 DNS 的 IP:端口")
	fs.StringVar(&o.tlsName, "dns-tls", o.tlsName, "选填 DNS 服务器的证书域名")
	fs.IntVar(&o.port, "port", o.port, "IPv6 服务端口")
	fs.IntVar(&o.listen, "listen", o.listen, "手机 127.0.0.1 的监听端口")
	fs.IntVar(&o.listen4, "listen4", o.listen4, "只使用 TXT 中的 IPv4 映射，0 关闭此入口")
	fs.IntVar(&o.listen6, "listen6", o.listen6, "只使用 AAAA 中的 IPv6 地址，0 关闭此入口")
	fs.DurationVar(&o.interval, "interval", o.interval, "活动连接复核间隔，10 秒至 1 小时")
}

// Always start from command-line defaults. A removed key must not keep its
// old value, especially when switching from a separate TXT name to one host.
func (o options) load(path string) (options, error) {
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return options{}, errors.New("无法读取手机配置文件")
		}
		defer f.Close()
		fs := flag.NewFlagSet("mobile.conf", flag.ContinueOnError)
		o.register(fs)
		scanner := bufio.NewScanner(f)
		for line := 1; scanner.Scan(); line++ {
			raw := strings.TrimSpace(scanner.Text())
			if raw == "" || strings.HasPrefix(raw, "#") {
				continue
			}
			key, value, ok := strings.Cut(raw, "=")
			if !ok || fs.Set(strings.TrimSpace(key), strings.TrimSpace(value)) != nil {
				return options{}, fmt.Errorf("mobile.conf 第 %d 行无效，请检查选项名和取值", line)
			}
		}
		if scanner.Err() != nil {
			return options{}, errors.New("手机配置文件读取失败或单行过长")
		}
	}
	if o.txt == "" {
		o.txt = o.host
	}
	if !domain(o.host) || !recordName(o.txt, true) {
		return options{}, errors.New("请用 host 和可选的 txt 指定小写完整域名")
	}
	if o.listen < 1 || o.listen > 65535 || o.listen4 < 0 || o.listen4 > 65535 || o.listen6 < 0 || o.listen6 > 65535 ||
		o.port < 1 || o.port > 65535 || o.interval < 10*time.Second || o.interval > time.Hour {
		return options{}, errors.New("监听端口、服务端口或刷新间隔无效")
	}
	if o.listen == o.listen4 || o.listen == o.listen6 || o.listen4 != 0 && o.listen4 == o.listen6 {
		return options{}, errors.New("已启用的 listen、listen4 和 listen6 端口须互不相同")
	}
	return o, nil
}

func (o options) newBridge() (*bridge, error) {
	var r recordResolver = systemResolver()
	if o.dns != "" || o.tlsName != "" {
		var err error
		r, err = resolver(o.dns, o.tlsName)
		if err != nil {
			return nil, err
		}
	}
	dialer := newDialer()
	dialer.KeepAlive = 30 * time.Second
	return &bridge{
		lookup: func(ctx context.Context) endpoints {
			return lookup(ctx, r, o.host, o.txt, uint16(o.port))
		},
		dial:     dialer.DialContext,
		interval: o.interval,
		sessions: make(map[net.Conn]netip.AddrPort),
	}, nil
}
