package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAccessLogRotationAndPrivacy(t *testing.T) {
	a := &accessLog{path: filepath.Join(t.TempDir(), "access.log"), limit: 256}
	for i, method := range []string{http.MethodGet, http.MethodHead, http.MethodGet} {
		r := httptest.NewRequest(method, fmt.Sprintf("http://example.test/item%d?token=query-test", i), strings.NewReader("body-test"))
		r.RemoteAddr = "[2001:db8::2]:12345"
		r.Header.Set("Authorization", "header-test")
		w := httptest.NewRecorder()
		a.serve(w, r, "example", "example.test", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			if _, err := w.Write([]byte("ok")); err != nil {
				t.Fatal(err)
			}
		})
		if w.Code != http.StatusAccepted || w.Body.String() != "ok" {
			t.Fatal("response changed by logging")
		}
	}
	for _, want := range []struct {
		file, path, method string
		bytes              int64
	}{
		{a.path, "/item2", http.MethodGet, 2},
		{a.path + ".1", "/item1", http.MethodHead, 0},
	} {
		info, err := os.Stat(want.file)
		if err != nil || info.Size() > a.limit || info.Mode().Perm() != 0600 {
			t.Fatalf("invalid log file: %v, %v", info, err)
		}
		body, err := os.ReadFile(want.file)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"query-test", "body-test", "header-test"} {
			if strings.Contains(string(body), secret) {
				t.Fatal("logged sensitive request data")
			}
		}
		var entry accessEntry
		if err := json.Unmarshal(body, &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Remote != "2001:db8::2" || entry.Site != "example" || entry.Host != "example.test" || entry.Path != want.path ||
			entry.Method != want.method || entry.Status != http.StatusAccepted || entry.Bytes != want.bytes || entry.Time.IsZero() {
			t.Fatalf("unexpected access entry: %+v", entry)
		}
	}
}
