// qingdu-probe verifies one TCP handshake or UDP echo from an external host.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"qingdu/internal/wanprobe"
)

type server struct {
	auth     []byte
	allowTXT []string
	allowed  []destination
	slots    chan struct{}
}

type destination struct {
	protocol string
	address  netip.AddrPort
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/probe" || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), s.auth) != 1 {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	defer r.Body.Close()
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, wanprobe.MaxMessage))
	var request wanprobe.Request
	if err != nil || json.Unmarshal(data, &request) != nil || !request.Valid() {
		http.Error(w, "Invalid probe request", http.StatusBadRequest)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		http.Error(w, "Probe busy", http.StatusTooManyRequests)
		return
	}
	if !slices.Contains(s.allowed, destination{request.Protocol, request.Address}) && !s.matchesTXT(r.Context(), request.Target) {
		http.Error(w, "Destination not permitted", http.StatusForbidden)
		return
	}
	result := wanprobe.NoReply
	if probe(r.Context(), request.Target) {
		result = wanprobe.Reachable
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(wanprobe.Response{Request: request, Result: result})
}

func probe(ctx context.Context, target wanprobe.Target) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, target.Protocol, target.Address.String())
	if err != nil {
		return false
	}
	defer conn.Close()
	if target.Protocol == "tcp" {
		return true
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var payload [32]byte
	rand.Read(payload[:])
	if _, err := conn.Write(payload[:]); err != nil {
		return false
	}
	var reply [len(payload) + 1]byte
	for {
		n, err := conn.Read(reply[:])
		if err != nil {
			return false
		}
		if bytes.Equal(reply[:n], payload[:]) {
			return true
		}
	}
}

// Resolve only administrator-configured names, independently of request data.
// A missing or ambiguous answer for this protocol grants no permission.
func (s *server) matchesTXT(ctx context.Context, target wanprobe.Target) bool {
	if len(s.allowTXT) == 0 {
		return false
	}
	lookup, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, name := range s.allowTXT {
		records, err := net.DefaultResolver.LookupTXT(lookup, name+".")
		if err == nil && matchesEndpoint(records, target) {
			return true
		}
	}
	return false
}
func matchesEndpoint(records []string, target wanprobe.Target) bool {
	found := false
	for _, value := range records {
		endpoint, ok := strings.CutPrefix(value, target.Protocol+"://")
		if !ok {
			continue
		}
		addr, err := netip.ParseAddrPort(endpoint)
		if err != nil || addr != target.Address || addr.Port() == 0 || !wanprobe.PublicAddr(addr.Addr()) {
			return false
		}
		found = true
	}
	return found
}

func parseAllowed(value string) ([]destination, error) {
	var allowed []destination
	for item := range strings.SplitSeq(value, ",") {
		proto, endpoint, _ := strings.Cut(strings.TrimSpace(item), "/")
		addr, err := netip.ParseAddrPort(endpoint)
		if err != nil || (proto != "tcp" && proto != "udp") || addr.Port() == 0 || !wanprobe.PublicAddr(addr.Addr()) {
			return nil, errors.New("-allow requires authorized destinations in tcp/IP:port or udp/[IPv6]:port format")
		}
		allowed = append(allowed, destination{proto, addr})
	}
	return allowed, nil
}

func loadToken(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 256 {
		return "", errors.New("-token-file requires a private regular file (mode 600)")
	}
	data, err := os.ReadFile(path)
	token := strings.TrimSpace(string(data))
	if err != nil || !wanprobe.ValidToken(token) {
		return "", errors.New("-token-file requires a 32 to 128 character URL-safe token")
	}
	return token, nil
}

func main() {
	listen := flag.String("listen", ":8443", "HTTPS listen address")
	cert := flag.String("cert", "", "TLS certificate chain in PEM format")
	key := flag.String("key", "", "TLS private key in PEM format")
	tokenFile := flag.String("token-file", "", "private file holding the probe token")
	allow := flag.String("allow", "", "comma-separated authorized destinations, e.g. tcp/IP:port,udp/[IPv6]:port")
	allowTXT := flag.String("allow-txt", "", "comma-separated trusted STUN TXT record names")
	flag.Parse()
	if *cert == "" || *key == "" {
		log.Fatal("-cert and -key are required")
	}
	var allowed []destination
	var names []string
	if *allow != "" || *allowTXT == "" {
		entries, err := parseAllowed(*allow)
		if err != nil {
			log.Fatal(err)
		}
		allowed = entries
	}
	if *allowTXT != "" {
		for _, raw := range strings.Split(*allowTXT, ",") {
			name := strings.TrimSuffix(strings.TrimSpace(raw), ".")
			if len(names) >= 16 || len(name) > 253 || !strings.Contains(name, ".") || strings.Contains(name, "..") || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") != "" {
				log.Fatal("invalid -allow-txt name or too many entries")
			}
			names = append(names, name)
		}
	}
	token, err := loadToken(*tokenFile)
	if err != nil {
		log.Fatal(err)
	}
	https := &http.Server{
		Addr: *listen, Handler: &server{auth: []byte("Bearer " + token), allowed: allowed, allowTXT: names, slots: make(chan struct{}, 8)},
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 7 * time.Second,
		IdleTimeout: 20 * time.Second, MaxHeaderBytes: 4096,
	}
	log.Fatal(https.ListenAndServeTLS(*cert, *key))
}
