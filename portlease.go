package main

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Optional IPv4 upstream leases supplement STUN. Only a STUN response
// can publish a public endpoint or update a downstream application.
const leaseSeconds = 180

const servicePrefix = "urn:schemas-upnp-org:service:"

func validIGDService(name string) bool {
	return name == "WANIPConnection:1" || name == "WANIPConnection:2" || name == "WANPPPConnection:1"
}

func (s section) validateLease() error {
	gateway, control := s["natpmp_gateway"], s["upnp_url"]
	if gateway == "" && control == "" {
		return nil
	}
	if s.get("family", ipv4) != ipv4 || gateway != "" && control != "" {
		return errors.New("上游端口租约仅支持 IPv4，请在 NAT-PMP 和 UPnP 中选择一种")
	}
	if service := s["upnp_service"]; service != "" && !validIGDService(service) {
		return errors.New("UPnP 服务类型无效")
	}
	if strings.HasPrefix(control, "auto:") {
		gateway = strings.TrimPrefix(control, "auto:")
	} else if control != "" {
		u, err := url.Parse(control)
		if err != nil || u.Scheme != "http" || u.User != nil || u.Path == "" || u.Fragment != "" || u.RawQuery != "" || len(control) > 1024 {
			return errors.New("请填写上游 UPnP WANIPConnection 的 HTTP 控制地址和路径")
		}
		if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
			return errors.New("UPnP 控制地址须含有效端口")
		}
		gateway = u.Hostname()
	}
	addr, err := netip.ParseAddr(gateway)
	if err != nil || !addr.Is4() || !(addr.IsPrivate() || sharedIPv4.Contains(addr)) {
		return errors.New("上游网关须为私有或共享 IPv4 地址")
	}
	return nil
}

type leaseStatus struct {
	label string
	port  uint16
	until time.Time
}

func (s section) maintainLease(ctx context.Context, link uplink, state *bindingState, refresh chan struct{}) {
	label := "NAT-PMP"
	if s["upnp_url"] != "" {
		label = "UPnP"
	}
	var lease leaseStatus
	var requested uint16
	var discovered section
	for ctx.Err() == nil {
		run, cancel := context.WithTimeout(ctx, 4*time.Second)
		var port uint16
		var lifetime time.Duration
		var err error
		if gateway, auto := strings.CutPrefix(s["upnp_url"], "auto:"); auto {
			if discovered == nil {
				discovered, err = s.discoverIGD(run, link, gateway)
			}
			if err == nil {
				port, lifetime, err = discovered.upnpLease(run, link)
			}
			if err != nil {
				discovered = nil
			}
		} else if s["upnp_url"] != "" {
			port, lifetime, err = s.upnpLease(run, link)
		} else {
			gateway := net.JoinHostPort(s["natpmp_gateway"], "5351")
			port, lifetime, err = s.natPMPLease(run, link, gateway, requested)
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		next := 30 * time.Second
		if err == nil {
			requested = port
			lease = leaseStatus{label: label, port: port, until: time.Now().Add(lifetime)}
			next = max(time.Second, lifetime/2)
		} else if time.Now().After(lease.until) {
			requested = 0
			lease = leaseStatus{label: label}
		}
		old := state.lease.Load()
		snapshot := lease
		state.lease.Store(&snapshot)
		if old == nil || old.port != lease.port {
			notify(refresh)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
	}
}

func (s section) natPMPLease(ctx context.Context, link uplink, gateway string, requested uint16) (uint16, time.Duration, error) {
	dialer := net.Dialer{LocalAddr: &net.UDPAddr{IP: link.addr.AsSlice()}}
	c, err := dialer.DialContext(ctx, "udp4", gateway)
	if err != nil {
		return 0, 0, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	var msg [12]byte
	msg[1] = 1
	if s["proto"] == "tcp" {
		msg[1] = 2
	}
	entry, _ := s.ingressPorts()
	inside := uint16(entry)
	if requested == 0 {
		requested = inside
	}
	binary.BigEndian.PutUint16(msg[4:], inside)
	binary.BigEndian.PutUint16(msg[6:], requested)
	binary.BigEndian.PutUint32(msg[8:], leaseSeconds)
	if _, err = c.Write(msg[:]); err != nil {
		return 0, 0, err
	}
	var reply [17]byte
	n, err := c.Read(reply[:])
	if err != nil {
		return 0, 0, err
	}
	port := binary.BigEndian.Uint16(reply[10:])
	lifetime := binary.BigEndian.Uint32(reply[12:])
	if n != 16 || reply[0] != 0 || reply[1] != msg[1]+128 || binary.BigEndian.Uint16(reply[2:]) != 0 || binary.BigEndian.Uint16(reply[8:]) != inside || port == 0 || lifetime == 0 {
		return 0, 0, errors.New("NAT-PMP 租约未确认")
	}
	return port, time.Duration(min(lifetime, leaseSeconds)) * time.Second, nil
}

func igdTransport(link uplink) *http.Transport {
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: link.addr.AsSlice()}}
	return &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true, MaxResponseHeaderBytes: 16384}
}

func sameGateway(u *url.URL, gateway string) bool {
	if u.Scheme != "http" || u.Hostname() != gateway || u.User != nil || u.Fragment != "" || len(u.String()) > 1024 {
		return false
	}
	if u.Port() == "" {
		return u.Host == gateway
	}
	p, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && p != 0
}

// Accept only a gateway selected by the user. Neither the multicast reply
// nor a URL in its description can send a control request to another host.
func (s section) discoverIGD(ctx context.Context, link uplink, gateway string) (section, error) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: link.addr.AsSlice()})
	if err != nil {
		return nil, err
	}
	defer sock.Close()
	stop := context.AfterFunc(ctx, func() { sock.Close() })
	defer stop()
	sock.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	const search = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
	if _, err = sock.WriteToUDP([]byte(search), &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}); err != nil {
		return nil, err
	}
	var buf [4096]byte
	for {
		n, peer, err := sock.ReadFromUDP(buf[:])
		if err != nil {
			return nil, err
		}
		if peer.IP.String() != gateway {
			continue
		}
		for line := range strings.SplitSeq(string(buf[:n]), "\r\n") {
			key, value, _ := strings.Cut(line, ":")
			if !strings.EqualFold(key, "location") {
				continue
			}
			req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSpace(value), nil)
			if err != nil || !sameGateway(req.URL, gateway) {
				continue
			}
			resp, err := igdTransport(link).RoundTrip(req)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return nil, errors.New("UPnP 描述请求失败")
			}
			return s.igdControl(req.URL, resp.Body)
		}
	}
}

func (s section) igdControl(location *url.URL, body io.Reader) (section, error) {
	dec := xml.NewDecoder(io.LimitReader(body, 128<<10))
	for {
		token, err := dec.Token()
		if err != nil {
			return nil, errors.New("未找到可用的 UPnP 映射服务")
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "service" {
			continue
		}
		var item struct {
			Type    string `xml:"serviceType"`
			Control string `xml:"controlURL"`
		}
		if err := dec.DecodeElement(&item, &start); err != nil {
			return nil, err
		}
		name, ok := strings.CutPrefix(strings.TrimSpace(item.Type), servicePrefix)
		if !ok || !validIGDService(name) || strings.TrimSpace(item.Control) == "" {
			continue
		}
		control, err := location.Parse(strings.TrimSpace(item.Control))
		if err != nil || !sameGateway(control, location.Hostname()) || control.Path == "" {
			continue
		}
		result := maps.Clone(s)
		result["upnp_service"] = name
		result["upnp_url"] = control.String()
		return result, nil
	}
}

func (s section) upnpLease(ctx context.Context, link uplink) (uint16, time.Duration, error) {
	service := servicePrefix + s.get("upnp_service", "WANIPConnection:1")
	const payload = `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
<s:Body><u:AddPortMapping xmlns:u="%s"><NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>%s</NewProtocol><NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Qingdu</NewPortMappingDescription><NewLeaseDuration>%d</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>`
	port, _ := s.ingressPorts()
	body := fmt.Sprintf(payload, service, port, strings.ToUpper(s["proto"]), port, link.addr, leaseSeconds)
	req, err := http.NewRequestWithContext(ctx, "POST", s["upnp_url"], strings.NewReader(body))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", strconv.Quote(service+"#AddPortMapping"))
	resp, err := igdTransport(link).RoundTrip(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	dec := xml.NewDecoder(io.LimitReader(resp.Body, 16384))
	confirmed := false
	for resp.StatusCode == http.StatusOK {
		token, err := dec.Token()
		if err == io.EOF && confirmed {
			return uint16(port), leaseSeconds * time.Second, nil
		}
		if err != nil {
			break
		}
		if start, ok := token.(xml.StartElement); ok {
			if start.Name.Local == "Fault" {
				break
			}
			if start.Name.Local == "AddPortMappingResponse" {
				confirmed = true
			}
		}
	}
	return 0, 0, errors.New("UPnP 租约未确认")
}
