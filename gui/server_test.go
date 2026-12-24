package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const bwExport = `{"items":[{"type":1,"name":"<b>A</b>","login":{"username":"u","password":"p"}}]}`

func start(t *testing.T) (*server, *httptest.Server) {
	s := newServer("")
	ts := httptest.NewServer(s.handler())
	s.host = ts.Listener.Addr().String()
	t.Cleanup(func() { s.stop(); ts.Close() })
	return s, ts
}

func call(t *testing.T, req *http.Request) (int, string) {
	t.Helper()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func post(ts *httptest.Server, path, token, body string) *http.Request {
	r, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("X-Session", token)
	}
	return r
}

func TestAccess(t *testing.T) {
	s, ts := start(t)
	code := s.code
	if n, _ := call(t, post(ts, "/api/session", "", "wrong")); n != 401 {
		t.Error("wrong code accepted:", n)
	}
	n, body := call(t, post(ts, "/api/session", "", code))
	var got struct{ Token string }
	json.Unmarshal([]byte(body), &got)
	if n != 200 || got.Token != s.token {
		t.Fatal("code refused:", n, body)
	}
	if n, _ := call(t, post(ts, "/api/session", "", code)); n != 401 {
		t.Error("code accepted twice:", n)
	}
	if n, _ := call(t, post(ts, "/api/session", "", "")); n != 401 {
		t.Error("empty code accepted:", n)
	}
	for _, path := range []string{"/api/inspect", "/api/run", "/api/quit"} {
		for _, token := range []string{"", "wrong"} {
			if n, _ := call(t, post(ts, path, token, bwExport)); n != 401 {
				t.Errorf("%s with token %q: %d", path, token, n)
			}
		}
	}
	r := post(ts, "/api/inspect", s.token, bwExport)
	r.Host = "evil.example"
	if n, _ := call(t, r); n != 403 {
		t.Error("foreign Host accepted:", n)
	}
	r = post(ts, "/api/inspect", s.token, bwExport)
	r.Header.Set("Origin", "http://127.0.0.1:1")
	if n, _ := call(t, r); n != 403 {
		t.Error("foreign Origin accepted:", n)
	}
}

func TestInspectAndRun(t *testing.T) {
	s, ts := start(t)
	if n, b := call(t, post(ts, "/api/inspect", s.token, bwExport)); n != 200 || !strings.Contains(b, `"logins":1`) {
		t.Error(n, b)
	}
	if n, b := call(t, post(ts, "/api/inspect", s.token, `{"encrypted":true}`)); n != 422 || !strings.Contains(b, "encrypted") {
		t.Error(n, b)
	}
	run := func(task string, files ...string) (int, string) {
		var b bytes.Buffer
		m := multipart.NewWriter(&b)
		for _, f := range files {
			w, _ := m.CreateFormFile("file", "x")
			io.WriteString(w, f)
		}
		m.Close()
		r := post(ts, "/api/run?task="+task, s.token, b.String())
		r.Header.Set("Content-Type", m.FormDataContentType())
		return call(t, r)
	}
	if n, b := run("dedupe-bitwarden", bwExport); n != 200 || !strings.Contains(b, `"kept":1`) {
		t.Error(n, b)
	}
	if n, _ := run("nonsense", bwExport); n != 422 {
		t.Error("unknown task:", n)
	}
	if n, _ := run("dedupe-bitwarden"); n != 422 {
		t.Error("no files:", n)
	}
	s.maxFile = 10
	if n, b := call(t, post(ts, "/api/inspect", s.token, bwExport)); n != 413 || !strings.Contains(b, "too large") {
		t.Error(n, b)
	}
}

func TestQuitsAfterTabCloses(t *testing.T) {
	s, ts := start(t)
	s.grace = 150 * time.Millisecond
	open := func() context.CancelFunc {
		ctx, cancel := context.WithCancel(context.Background())
		r, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/alive", nil)
		r.Header.Set("X-Session", s.token)
		if _, err := http.DefaultClient.Do(r); err != nil {
			t.Fatal(err)
		}
		return cancel
	}
	closeTab := open()
	closeTab()
	closeTab = open() // a reload
	select {
	case <-s.quit:
		t.Fatal("quit during a reload")
	case <-time.After(400 * time.Millisecond):
	}
	closeTab()
	select {
	case <-s.quit:
	case <-time.After(2 * time.Second):
		t.Fatal("still running after the tab closed")
	}
}
