package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"sync"
	"time"

	"github.com/bassidus/protonpass-bitwarden-sync/gui/internal/vault"
)

//go:embed web
var webFiles embed.FS

const maxFile = 128 << 20

// server handles one session with one browser tab. It keeps no vault data:
// every request carries the files it needs, and the result goes straight back.
type server struct {
	host    string // the only Host header accepted, e.g. 127.0.0.1:4242
	maxFile int64
	grace   time.Duration // how long to wait for a closed tab to come back

	mu    sync.Mutex
	code  string // one-time code from the address, "" once used
	token string // proves that a request comes from our page
	tabs  int
	idle  *time.Timer

	quit     chan struct{}
	quitOnce sync.Once
}

func newServer(host string) *server {
	return &server{
		host:    host,
		maxFile: maxFile,
		grace:   30 * time.Second,
		code:    rand.Text(),
		token:   rand.Text(),
		quit:    make(chan struct{}),
	}
}

func (s *server) stop() { s.quitOnce.Do(func() { close(s.quit) }) }

func (s *server) handler() http.Handler {
	web, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(web))
	mux.HandleFunc("POST /api/session", s.session)
	mux.HandleFunc("GET /api/alive", s.auth(s.alive))
	mux.HandleFunc("POST /api/inspect", s.auth(s.inspect))
	mux.HandleFunc("POST /api/run", s.auth(s.run))
	mux.HandleFunc("POST /api/quit", s.auth(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		s.stop()
	}))
	return s.guard(mux)
}

// guard keeps other websites (and DNS rebinding) out and sets the headers.
func (s *server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		origin := r.Header.Get("Origin")
		if r.Host != s.host || origin != "" && origin != "http://"+s.host {
			fail(w, http.StatusForbidden, "Request refused.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !same(r.Header.Get("X-Session"), s.token) {
			fail(w, http.StatusUnauthorized, "This page isn't connected to the app. Start the app again.")
			return
		}
		next(w, r)
	}
}

// session trades the one-time code in the address for the session token, so
// that the address is worthless to anyone who sees it later.
func (s *server) session(w http.ResponseWriter, r *http.Request) {
	code, _ := io.ReadAll(io.LimitReader(r.Body, 100))
	s.mu.Lock()
	ok := s.code != "" && same(string(code), s.code)
	if ok {
		s.code = ""
	}
	s.mu.Unlock()
	if !ok {
		fail(w, http.StatusUnauthorized, "This link has already been used. Start the app again.")
		return
	}
	reply(w, map[string]string{"token": s.token})
}

// alive stays open for as long as the tab does. When the last tab has been
// gone for a while (long enough to reload the page), the app quits.
func (s *server) alive(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.tabs++
	if s.idle != nil {
		s.idle.Stop()
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.tabs--; s.tabs == 0 {
			s.idle = time.AfterFunc(s.grace, func() {
				s.mu.Lock()
				gone := s.tabs == 0
				s.mu.Unlock()
				if gone {
					s.stop()
				}
			})
		}
	}()
	w.Header().Set("Content-Type", "text/plain")
	flush := http.NewResponseController(w)
	flush.Flush()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.quit:
			return
		case <-tick.C:
			if _, err := io.WriteString(w, "."); err != nil || flush.Flush() != nil {
				return
			}
		}
	}
}

func (s *server) inspect(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.maxFile))
	if err != nil {
		failRead(w, err)
		return
	}
	export, err := vault.Load(data)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	reply(w, export.Summary())
}

func (s *server) run(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2*s.maxFile+1<<20)
	// Read the parts by hand: ParseMultipartForm would write large files to
	// the temp directory in plain text.
	parts, err := r.MultipartReader()
	if err != nil {
		failRead(w, err)
		return
	}
	var files [][]byte
	for len(files) < 2 {
		part, err := parts.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			failRead(w, err)
			return
		}
		data, err := io.ReadAll(part)
		if err != nil {
			failRead(w, err)
			return
		}
		files = append(files, data)
	}
	result, err := vault.Run(vault.Task(r.URL.Query().Get("task")), files...)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	reply(w, result)
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func failRead(w http.ResponseWriter, err error) {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		fail(w, http.StatusRequestEntityTooLarge, "This file is too large to be a vault export.")
		return
	}
	fail(w, http.StatusBadRequest, "The file couldn't be read. Try adding it again.")
}
