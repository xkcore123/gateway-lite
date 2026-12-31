package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/netip"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var mailboxUser = regexp.MustCompile(`^[A-Za-z0-9_+%-]+([.][A-Za-z0-9_+%-]+)*$`)

func validMailbox(address string) bool {
	user, domain, ok := strings.Cut(address, "@")
	return ok && len(address) <= 254 && len(user) <= 64 && mailboxUser.MatchString(user) && hostname(strings.ToLower(domain))
}

func validMailServer(server string) bool {
	host, port, err := net.SplitHostPort(server)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && !ip.Is4In6() && ip.Is6() == strings.HasPrefix(server, "[")
	}
	return hostname(strings.ToLower(host)) && !numericIPv4.MatchString(host) && !strings.HasPrefix(server, "[")
}

func (g *gateway) sendMail(ctx context.Context, s section, addr netip.AddrPort) error {
	password, err := readSecret(s["secret"])
	if err != nil {
		return err
	}
	if strings.ContainsAny(password, "\r\n\x00") {
		return errors.New("邮件凭据须为单行")
	}
	name := s["mapping"]
	endpoint := g.config.byName[name]["proto"] + "://" + addr.String()
	subject := mime.QEncoding.Encode("utf-8", "轻渡映射更新 · "+name)
	message := fmt.Sprintf("From: %s\r\nTo: %s\r\nDate: %s\r\nSubject: %s\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		s["email"], s["recipient"], time.Now().Format(time.RFC1123Z), subject, endpoint)
	return deliverMail(ctx, s, password, message)
}

// Do not propagate SMTP replies: servers may echo account or recipient data.
func deliverMail(ctx context.Context, s section, password, message string) error {
	run, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	host, _, _ := net.SplitHostPort(s["server"])
	dialer := tls.Dialer{Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	conn, err := dialer.DialContext(run, "tcp", s["server"])
	if err != nil {
		return errors.New("SMTPS 连接或证书验证失败")
	}
	defer conn.Close()
	stop := context.AfterFunc(run, func() { conn.Close() })
	defer stop()
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return errors.New("SMTPS 服务器握手失败")
	}
	if err := client.Auth(smtp.PlainAuth("", s["email"], password, host)); err != nil {
		return errors.New("SMTPS 认证失败")
	}
	if client.Mail(s["email"]) != nil || client.Rcpt(s["recipient"]) != nil {
		return errors.New("SMTPS 发件或收件地址未获确认")
	}
	data, err := client.Data()
	if err != nil {
		return errors.New("SMTPS 服务器拒绝接收正文")
	}
	if _, err := io.WriteString(data, message); err != nil {
		return errors.New("SMTPS 正文写入失败")
	}
	// DATA's final 250 commits the delivery. A lost QUIT reply must not resend it.
	if err := data.Close(); err != nil {
		return errors.New("SMTPS 服务器未确认接收")
	}
	conn.SetDeadline(time.Now().Add(time.Second))
	client.Quit()
	return nil
}
