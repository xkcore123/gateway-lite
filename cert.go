package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"qingdu/internal/wanprobe"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
)

const certDir = "/etc/qingdu/certs/"

type certificate struct {
	pair     atomic.Pointer[tls.Certificate]
	hosts    []string
	checking bool // guarded by gateway.mu
	deployed string
	baseline string // last installed chain observed by the certificate worker
	// Set only while preparing a new ACME configuration, before publishing the Web table.
	partial *tls.Certificate
}

func validACMEHosts(raw string) bool {
	names := strings.Fields(raw)
	if len(names) == 0 || len(names) > 2 {
		return false
	}
	base := strings.TrimPrefix(names[0], "*.")
	if !hostname(base) {
		return false
	}
	return len(names) == 1 || (slices.Contains(names, base) && slices.Contains(names, "*."+base))
}

func hasRequestedNames(leaf *x509.Certificate, names []string) bool {
	for _, name := range names {
		if !slices.Contains(leaf.DNSNames, name) && (net.ParseIP(name) == nil || leaf.VerifyHostname(name) != nil) {
			return false
		}
	}
	return true
}

func validPEMPath(p string) bool { return strings.HasPrefix(p, "/etc/") && filepath.Clean(p) == p }
func certPath(s section) string {
	prefix := "live-"
	if s["staging"] == "1" {
		prefix = "test-"
	}
	if s["ca_url"] != "" {
		prefix = "ca-" + digestHex([]byte(s["ca_url"]))[:16] + "-"
	}
	return certDir + prefix + s.id() + ".pem"
}
func (c *certificate) validate(pair *tls.Certificate) error {
	if pair.Leaf == nil {
		var err error
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return err
		}
	}
	for _, host := range c.hosts {
		if pair.Leaf.VerifyHostname(host) != nil {
			return errors.New("证书与站点域名不匹配")
		}
	}
	return nil
}
func (c *certificate) load(s section) error {
	cert, key := s["chain"], s["key"]
	if s["mode"] == "acme" {
		cert = certPath(s)
		key = cert
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return errors.New("证书或私钥读取失败")
	}
	if err = c.validate(&pair); err != nil {
		// Adding a site can leave the cached certificate valid for only the old names.
		if s["mode"] == "acme" && pair.Leaf != nil {
			c.partial = &pair
		}
		return err
	}
	if s["mode"] == "acme" && len(c.hosts) == 0 && !hasRequestedNames(pair.Leaf, strings.Fields(s["host"])) {
		return errors.New("待申请新域名证书")
	}
	c.pair.Store(&pair)
	return nil
}
func (c *certificate) status() string {
	pair := c.pair.Load()
	if pair == nil {
		return "等待签发"
	}
	return "到期日 " + pair.Leaf.NotAfter.Format("2006-01-02")
}
func atomicWrite(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".qingdu-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
func keyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	b, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b}), nil
}
func accountKey() (*ecdsa.PrivateKey, error) {
	path := certDir + "account.key"
	b, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("ACME 账户密钥无效")
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	data, err := keyPEM(k)
	if err != nil {
		return nil, err
	}
	return k, atomicWrite(path, data)
}

type dnsChallenge struct {
	uri       string
	name      string
	value     string
	challenge *acme.Challenge
	recordID  string
}

func prepareDNSChallenge(ctx context.Context, client *acme.Client, uri string) (dnsChallenge, error) {
	auth, err := client.GetAuthorization(ctx, uri)
	if err != nil {
		return dnsChallenge{}, errors.New("ACME 授权查询失败")
	}
	if auth.Status == acme.StatusValid {
		return dnsChallenge{}, nil
	}
	for _, challenge := range auth.Challenges {
		if challenge.Type == "dns-01" {
			value, err := client.DNS01ChallengeRecord(challenge.Token)
			if err != nil {
				return dnsChallenge{}, err
			}
			name := "_acme-challenge." + strings.TrimPrefix(auth.Identifier.Value, "*.")
			return dnsChallenge{uri: uri, name: name, value: value, challenge: challenge}, nil
		}
	}
	return dnsChallenge{}, errors.New("缺少 DNS-01 挑战")
}

func authorizeOrder(ctx context.Context, client *acme.Client, api challengeAPI, urls []string, s section) (result error) {
	var pending []dnsChallenge
	defer func() {
		for _, item := range pending {
			if item.recordID != "" {
				cleanup, stop := context.WithTimeout(context.Background(), 8*time.Second)
				if err := api.remove(cleanup, item.recordID); err != nil {
					result = errors.Join(result, errors.New("挑战 TXT 清理失败，请核对 DNS 记录"))
				}
				stop()
			}
		}
	}()
	// The base name and wildcard share one DNS record set. Publish them together
	// and retain both values until all authorizations have completed.
	for _, uri := range urls {
		item, err := prepareDNSChallenge(ctx, client, uri)
		if err != nil {
			return err
		}
		if item.challenge == nil {
			continue
		}
		id, err := api.write(ctx, item.name, "TXT", item.value, true)
		if err != nil {
			return err
		}
		if id == "" {
			return errors.New("缺少 TXT 记录编号")
		}
		item.recordID = id
		pending = append(pending, item)
	}
	if len(pending) == 0 {
		return nil
	}
	resolver := net.DefaultResolver
	if s["resolver"] != "" {
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, s["resolver"])
		}}
	}
	for {
		select {
		case <-ctx.Done():
			return errors.New("等待 TXT 生效超时")
		case <-time.After(time.Duration(s.number("dns_wait", 6)) * time.Second):
		}
		results := map[string][]string{}
		ready := true
		for _, item := range pending {
			txt, cached := results[item.name]
			if !cached {
				txt, _ = resolver.LookupTXT(ctx, item.name+".")
				results[item.name] = txt
			}
			ready = ready && slices.Contains(txt, item.value)
		}
		if ready {
			break
		}
	}
	for _, item := range pending {
		if _, err := client.Accept(ctx, item.challenge); err != nil {
			return errors.New("ACME 提交挑战失败")
		}
		if _, err := client.WaitAuthorization(ctx, item.uri); err != nil {
			return errors.New("DNS-01 验证失败")
		}
	}
	return nil
}
func (c *certificate) fingerprint() string {
	return chainFingerprint(c.pair.Load())
}

func chainFingerprint(pair *tls.Certificate) string {
	if pair == nil {
		return ""
	}
	h := sha256.New()
	for _, der := range pair.Certificate {
		h.Write(der)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// A manual renewal bypasses only the time window. All issuance, name
// checks, persistence and activation still use the scheduled worker.
func (g *gateway) checkCert(ctx context.Context, name string, manual bool) time.Time {
	c, s := g.certs[name], g.config.byName[name]
	g.mu.Lock()
	if !manual && g.manualResults[name] == pending {
		g.mu.Unlock()
		return time.Time{}
	}
	c.checking = true
	g.mu.Unlock()
	err := c.renew(ctx, s, manual)
	if err == nil {
		err = c.deploy(ctx, s)
	}
	delay := 5 * time.Minute
	if s["mode"] == "acme" {
		delay = 12 * time.Hour
	}
	status := c.status()
	if err != nil {
		status = err.Error() + " · " + status
		if s["mode"] == "acme" {
			delay = time.Hour
		}
	} else {
		c.publishChange(g.ruleHooks[name])
	}
	g.mu.Lock()
	c.checking = false
	g.notes[name] = status
	if manual {
		g.manualResults[name] = time.Now().Format("15:04:05") + " · " + status
	}
	g.mu.Unlock()
	notify(g.manualChanged)
	return time.Now().Add(delay)
}

func (c *certificate) publishChange(hooks []*ruleHook) {
	if len(hooks) == 0 {
		return
	}
	sum := c.fingerprint()
	if sum == "" || sum == c.baseline {
		return
	}
	c.baseline = sum
	event := ruleEvent{value: sum, expires: c.pair.Load().Leaf.NotAfter.UTC().Format(time.RFC3339)}
	for _, hook := range hooks {
		hook.publish(event)
	}
}

func (c *certificate) renew(ctx context.Context, s section, force bool) error {
	if s["mode"] == "pem" {
		return c.load(s)
	}
	names := strings.Fields(s["host"])
	window := time.Duration(s.number("renew_days", 30)) * 24 * time.Hour
	if pair := c.pair.Load(); !force && pair != nil && hasRequestedNames(pair.Leaf, names) {
		if lifetime := pair.Leaf.NotAfter.Sub(pair.Leaf.NotBefore); !pair.Leaf.NotBefore.IsZero() && lifetime > 0 && lifetime <= window {
			window = lifetime / 3
		}
		if time.Until(pair.Leaf.NotAfter) > window {
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.number("order_timeout", 240))*time.Second)
	defer cancel()
	var api challengeAPI
	var err error
	if s["challenge"] != "http" {
		if s.get("provider", "cloudflare") == "cloudflare" {
			api, err = cloudflare(ctx, s)
		} else {
			api, err = newNative(s)
		}
	}
	if err != nil {
		return err
	}
	if err = os.MkdirAll(certDir, 0700); err != nil {
		return err
	}
	account, err := accountKey()
	if err != nil {
		return err
	}
	httpClient, err := s.outboundClient()
	if err != nil {
		return err
	}
	client := &acme.Client{Key: account, HTTPClient: httpClient, DirectoryURL: s["ca_url"]}
	if s["staging"] == "1" {
		client.DirectoryURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
	}
	registration := &acme.Account{Contact: []string{"mailto:" + s["email"]}}
	if s["eab_secret"] != "" {
		raw, err := readSecret(s["eab_secret"])
		if err != nil {
			return err
		}
		id, value, _ := strings.Cut(raw, ":")
		key, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(value, "="))
		if err != nil || id == "" || len(key) == 0 {
			return errors.New("EAB 请填 KID:Base64URL密钥")
		}
		registration.ExternalAccountBinding = &acme.ExternalAccountBinding{KID: id, Key: key}
	}
	_, err = client.Register(ctx, registration, acme.AcceptTOS)
	if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return errors.New("ACME 账户注册失败")
	}
	var options []acme.OrderOption
	if s["profile"] != "" {
		options = append(options, acme.WithOrderIssuanceProfile(acme.ProfileName(s["profile"])))
	}
	request := requestedCertificate(names)
	identifiers := acme.DomainIDs(request.DNSNames...)
	for _, ip := range request.IPAddresses {
		identifiers = append(identifiers, acme.IPIDs(ip.String())...)
	}
	order, err := client.AuthorizeOrder(ctx, identifiers, options...)
	if err != nil {
		return errors.New("ACME 创建订单失败")
	}
	if s["challenge"] == "http" {
		err = authorizeHTTP(ctx, client, order.AuthzURLs, names)
	} else {
		err = authorizeOrder(ctx, client, api, order.AuthzURLs, s)
	}
	if err != nil {
		return err
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return errors.New("ACME 订单未就绪")
	}
	var key crypto.Signer
	switch s["key_type"] {
	case "rsa2048":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa3072":
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	case "p384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: request.DNSNames, IPAddresses: request.IPAddresses}, key)
	if err != nil {
		return err
	}
	chain, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return errors.New("ACME 签发失败")
	}
	bundle, err := encodeBundle(key, chain)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(bundle, bundle)
	if err != nil {
		return err
	}
	if err = c.validate(&pair); err != nil {
		return err
	}
	if !hasRequestedNames(pair.Leaf, names) {
		return errors.New("签发的证书未包含全部申请域名")
	}
	// Persist a matching key and chain in one rename; existing connections keep their certificate.
	if err = atomicWrite(certPath(s), bundle); err != nil {
		return err
	}
	c.pair.Store(&pair)
	return nil
}

type challengeAPI interface {
	write(context.Context, string, string, string, bool) (string, error)
	remove(context.Context, string) error
}

func (c cf) write(ctx context.Context, host, kind, value string, _ bool) (string, error) {
	var created record
	err := c.call(ctx, "POST", "", map[string]any{"type": kind, "name": host, "content": value, "ttl": 60}, &created)
	return created.ID, err
}
func (c cf) remove(ctx context.Context, id string) error {
	return c.call(ctx, "DELETE", "/"+id, nil, nil)
}
func encodeBundle(key any, chain [][]byte) ([]byte, error) {
	data, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	bundle := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: data})
	for _, der := range chain {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return bundle, nil
}

// A single atomic bundle keeps the exported private key and chain together.
// The administrator's script can transfer it or reload dependent services.
func (c *certificate) deploy(ctx context.Context, s section) error {
	if s["export"] == "" && s["deploy_script"] == "" {
		return nil
	}
	sum := c.fingerprint()
	if sum == "" || c.deployed == sum {
		return nil
	}
	pair := c.pair.Load()
	path := ""
	if s["export"] != "" {
		path = "/etc/qingdu/export/" + s["export"] + ".pem"
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		data, err := encodeBundle(pair.PrivateKey, pair.Certificate)
		if err != nil {
			return err
		}
		old, _ := os.ReadFile(path)
		if !bytes.Equal(old, data) {
			if err = atomicWrite(path, data); err != nil {
				return err
			}
		}
	}
	if s["deploy_script"] != "" {
		run, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		cmd, err := scriptCommand(run, "/etc/qingdu/jobs", s["deploy_script"])
		if err != nil {
			return err
		}
		cmd.Env = append(cmd.Env, "CERT_RULE="+s.id(), "CERT_SHA256="+sum, "CERT_BUNDLE="+path)
		if err = cmd.Run(); err != nil {
			return errors.New("证书部署脚本失败")
		}
	}
	c.deployed = sum
	return nil
}
func (s section) validOrder() bool {
	if s.validateOutbound() != nil || s.checkRange("dns_wait", 1, 120) != nil || s.checkRange("order_timeout", 30, 1800) != nil {
		return false
	}
	if s["resolver"] != "" {
		addr, err := netip.ParseAddrPort(s["resolver"])
		if err != nil || addr.Port() == 0 {
			return false
		}
	}
	if s["ca_url"] != "" && (!validHTTPS(s["ca_url"]) || s["staging"] == "1") || s["eab_secret"] != "" && !identifier.MatchString(s["eab_secret"]) {
		return false
	}
	switch s["key_type"] {
	case "", "p256", "p384", "rsa2048", "rsa3072":
	default:
		return false
	}
	if s["challenge"] == "http" {
		names := strings.Fields(s["host"])
		if len(names) == 0 || len(names) > 20 {
			return false
		}
		for i, name := range names {
			if slices.Contains(names[:i], name) {
				return false
			}
			if ip, err := netip.ParseAddr(name); err == nil {
				if !wanprobe.PublicAddr(ip) || ip.String() != name {
					return false
				}
			} else if !hostname(name) || numericIPv4.MatchString(name) {
				return false
			}
		}
		return true
	}
	if s.get("challenge", "dns") != "dns" || !identifier.MatchString(s["secret"]) {
		return false
	}
	switch s.get("provider", "cloudflare") {
	case "cloudflare":
		if !validCF(s) {
			return false
		}
	case "alidns", "dnspod":
		if !hostname(s["domain"]) {
			return false
		}
	default:
		return false
	}
	if s["domain"] == "" {
		return validACMEHosts(s["host"])
	}
	names := strings.Fields(s["host"])
	if len(names) < 1 || len(names) > 20 {
		return false
	}
	for i, name := range names {
		host := strings.TrimPrefix(name, "*.")
		if !hostname(host) || !inZone(host, s["domain"]) || slices.Contains(names[:i], name) {
			return false
		}
	}
	return true
}

func requestedCertificate(names []string) x509.Certificate {
	var cert x509.Certificate
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			cert.IPAddresses = append(cert.IPAddresses, ip)
		} else {
			cert.DNSNames = append(cert.DNSNames, name)
		}
	}
	return cert
}

// Challenges are short-lived, exact Host + path bindings shared by the HTTP
// listeners while a certificate worker owns the order.
var httpProofs sync.Map

func serveProof(w http.ResponseWriter, r *http.Request) bool {
	if r.TLS != nil || r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		return false
	}
	value, ok := httpProofs.Load(normalizedHost(r.Host) + r.URL.Path)
	if !ok {
		return false
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(value.(string)))
	return true
}
func authorizeHTTP(ctx context.Context, client *acme.Client, urls, names []string) error {
	for _, uri := range urls {
		auth, err := client.GetAuthorization(ctx, uri)
		if err != nil || !slices.Contains(names, auth.Identifier.Value) {
			return errors.New("HTTP-01 授权与申请目标不匹配")
		}
		if auth.Status == acme.StatusValid {
			continue
		}
		var selected *acme.Challenge
		for _, ch := range auth.Challenges {
			if ch.Type == "http-01" {
				selected = ch
				break
			}
		}
		if selected == nil {
			return errors.New("缺少 HTTP-01 挑战")
		}
		value, err := client.HTTP01ChallengeResponse(selected.Token)
		if err != nil {
			return err
		}
		key := auth.Identifier.Value + client.HTTP01ChallengePath(selected.Token)
		httpProofs.Store(key, value)
		_, err = client.Accept(ctx, selected)
		if err == nil {
			_, err = client.WaitAuthorization(ctx, uri)
		}
		httpProofs.Delete(key)
		if err != nil {
			return errors.New("HTTP-01 验证失败，请检查公网 80 端口是否到达轻渡 HTTP 站点")
		}
	}
	return nil
}
