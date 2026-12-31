package main

import (
	"bufio"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

const accessLogPath = runDir + "/access.log"

var webAccess = accessLog{path: accessLogPath, limit: 1 << 20}

type accessLog struct {
	path    string
	limit   int64
	mu      sync.Mutex
	errorAt time.Time
}

type accessEntry struct {
	Time   time.Time `json:"time"`
	Remote string    `json:"remote"`
	Site   string    `json:"site"`
	Host   string    `json:"host"`
	Method string    `json:"method"`
	Path   string    `json:"path"`
	Status int       `json:"status"`
	Bytes  int64     `json:"bytes"`
	Millis int64     `json:"duration_ms"`
}

func (a *accessLog) serve(w http.ResponseWriter, r *http.Request, site, host string, next http.HandlerFunc) {
	start := time.Now()
	reply := &accessResponse{ResponseWriter: w}
	defer func() {
		remote, _, _ := net.SplitHostPort(r.RemoteAddr)
		path := r.URL.EscapedPath()
		if r.Method == http.MethodHead {
			reply.bytes = 0
		}
		entry := accessEntry{Time: start.UTC(), Remote: remote, Site: site, Host: host,
			Method: r.Method[:min(len(r.Method), 32)], Path: path[:min(len(path), 2048)],
			Status: reply.status, Bytes: reply.bytes, Millis: time.Since(start).Milliseconds()}
		data, _ := json.Marshal(entry)
		a.mu.Lock()
		defer a.mu.Unlock()
		if err := a.append(append(data, '\n')); err != nil && time.Since(a.errorAt) >= time.Minute {
			a.errorAt = time.Now()
			log.Print("Web 访问日志写入失败")
		}
	}()
	next(reply, r)
	if reply.status == 0 {
		reply.status = http.StatusOK
	}
}

func (a *accessLog) append(data []byte) error {
	info, err := os.Stat(a.path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if info != nil && info.Size()+int64(len(data)) > a.limit {
		if err := os.Rename(a.path, a.path+".1"); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

type accessResponse struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *accessResponse) WriteHeader(code int) {
	w.ResponseWriter.WriteHeader(code)
	if w.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		w.status = code
	}
}

func (w *accessResponse) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *accessResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *accessResponse) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if err == nil && w.status == 0 {
		w.status = http.StatusOK
	}
	return err
}

func (w *accessResponse) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil && w.status == 0 {
		w.status = http.StatusSwitchingProtocols
	}
	return conn, rw, err
}
