//go:build coraza

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCorazaSitePolicy(t *testing.T) {
	p, err := compilePolicy(section{".name": "crs_policy", "engine": "crs", "path": "^/private$"})
	if err != nil {
		t.Fatal(err)
	}
	g := &gateway{webCounters: &webCounters{}, notes: map[string]string{}}
	h := p.wrap(g, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for _, test := range []struct {
		path   string
		status int
	}{{"/health", 204}, {"/private", 403}} {
		req := httptest.NewRequest("GET", test.path, nil)
		req.Host = "files.example"
		req.Header.Set("Accept", "text/html")
		req.Header.Set("User-Agent", "Qingdu-Test/1.0")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != test.status {
			t.Fatalf("%s returned %d, want %d, notes %v", test.path, w.Code, test.status, g.notes)
		}
	}
}
