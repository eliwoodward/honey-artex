package main

// One JSON event per HTTP request, written to a size-rotated JSONL file and
// (by default) to stdout so `docker compose logs` shows them too.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type EventLog struct {
	mu     sync.Mutex
	path   string
	f      *os.File
	size   int64
	max    int64
	stdout bool
}

func newEventLog(c *Config) *EventLog {
	l := &EventLog{path: c.LogFile, max: int64(c.RotateMB) << 20, stdout: c.LogStdout}
	if l.path != "" {
		_ = os.MkdirAll(filepath.Dir(l.path), 0o750)
		l.open()
	}
	return l
}

func (l *EventLog) open() {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		log.Printf("warning: cannot open event log %s: %v (events go to stdout only)", l.path, err)
		l.f = nil
		return
	}
	l.f, l.size = f, 0
	if st, err := f.Stat(); err == nil {
		l.size = st.Size()
	}
}

func (l *EventLog) Write(ev map[string]any) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stdout {
		_, _ = os.Stdout.Write(b)
	}
	if l.f == nil {
		return
	}
	if l.max > 0 && l.size+int64(len(b)) > l.max {
		l.f.Close()
		for i := 4; i >= 1; i-- {
			_ = os.Rename(fmt.Sprintf("%s.%d", l.path, i), fmt.Sprintf("%s.%d", l.path, i+1))
		}
		_ = os.Rename(l.path, l.path+".1")
		l.open()
		if l.f == nil {
			return
		}
	}
	n, _ := l.f.Write(b)
	l.size += int64(n)
}

func (l *EventLog) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		l.f.Close()
		l.f = nil
	}
}

// ---------- per-request notes ----------

// Event types, least to most interesting. A request keeps the highest one
// any handler assigned to it.
var eventOrder = []string{
	"probe",        // non-API path (UI, scanners)
	"api",          // API call that needed no login, or was refused one
	"session",      // authenticated read
	"init_denied",  // /api/auth/init on an initialized console
	"login_fail",   // wrong username or password
	"init_claim",   // /api/auth/init succeeded (console "taken over")
	"login_ok",     // logged in
	"action",       // authenticated write
	"harvest",      // request carried keys, webhooks, proxies, base URLs
	"exec",         // the fake shell "ran" something
	"forged_token", // valid signature on a token this install never issued
	"loot_hit",     // a planted example-loot value came back
}

func eventRank(e string) int {
	for i, x := range eventOrder {
		if x == e {
			return i + 1
		}
	}
	return 0
}

type ctxKey struct{}

type Note struct {
	mu     sync.Mutex
	event  string
	tags   []string
	fields map[string]any
}

func note(r *http.Request) *Note {
	if n, ok := r.Context().Value(ctxKey{}).(*Note); ok {
		return n
	}
	return &Note{fields: map[string]any{}}
}

func (n *Note) Set(k string, v any) {
	n.mu.Lock()
	n.fields[k] = v
	n.mu.Unlock()
}

func (n *Note) Event(e string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	seen := false
	for _, t := range n.tags {
		seen = seen || t == e
	}
	if !seen {
		n.tags = append(n.tags, e)
	}
	if eventRank(e) >= eventRank(n.event) {
		n.event = e
	}
}

// ---------- capture middleware ----------

type statusWriter struct {
	http.ResponseWriter
	status int
	n      int64
}

func (w *statusWriter) WriteHeader(c int) {
	if w.status == 0 {
		w.status = c
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	n, err := w.ResponseWriter.Write(b)
	w.n += int64(n)
	return n, err
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

const maxBodyRead = 1 << 20

var secretKey = regexp.MustCompile(`(?i)(api_?key|secret|token|passw(or)?d|webhook|proxy|base_?url|endpoint|access_?key|credential|dsn|cookie|bearer|authorization)`)

func (h *Honeypot) clientIP(r *http.Request) string {
	if h.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			return strings.TrimSpace(strings.Split(xff, ",")[0])
		}
		if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
			return xr
		}
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func (h *Honeypot) capture(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		var body []byte
		oversize := false
		if r.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(r.Body, maxBodyRead+1))
			if len(body) > maxBodyRead {
				body, oversize = body[:maxBodyRead], true
			}
			r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		n := &Note{fields: map[string]any{}}
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, n))
		sw := &statusWriter{ResponseWriter: w}
		sw.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(sw, r)

		ip := h.clientIP(r)
		if h.cfg.IgnoreIPs[ip] {
			return
		}
		_, port, _ := net.SplitHostPort(r.RemoteAddr)
		hdr := map[string]string{}
		for k, v := range r.Header {
			hdr[k] = strings.Join(v, ", ")
		}
		ev := map[string]any{
			"ts":         start.UTC().Format(time.RFC3339Nano),
			"src_ip":     ip,
			"src_port":   port,
			"method":     r.Method,
			"host":       r.Host,
			"path":       r.URL.Path,
			"query":      r.URL.RawQuery,
			"proto":      r.Proto,
			"ua":         r.UserAgent(),
			"headers":    hdr,
			"status":     sw.status,
			"resp_bytes": sw.n,
			"ms":         time.Since(start).Milliseconds(),
		}
		if len(body) > 0 {
			sum := sha256.Sum256(body)
			ev["body_len"] = len(body)
			ev["body_sha256"] = hex.EncodeToString(sum[:])
			lb := body
			if len(lb) > h.cfg.BodyMax {
				lb = lb[:h.cfg.BodyMax]
				ev["body_truncated"] = true
			}
			if oversize {
				ev["body_oversize"] = true
			}
			if utf8.Valid(lb) {
				ev["body"] = string(lb)
			} else {
				ev["body_b64"] = base64.StdEncoding.EncodeToString(lb)
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead && !strings.HasPrefix(r.URL.Path, "/api/auth/") {
				if hv := harvest(body); len(hv) > 0 {
					ev["harvest"] = hv
					n.Event("harvest")
				}
			}
		}
		hay := []string{r.URL.RawQuery, string(body)}
		for k, v := range r.Header {
			if k != "User-Agent" {
				hay = append(hay, strings.Join(v, " "))
			}
		}
		if hits := h.loot.match(hay...); len(hits) > 0 {
			ev["loot_hits"] = hits
			n.Event("loot_hit")
		}
		n.mu.Lock()
		if n.event == "" {
			if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp" {
				n.event = "api"
			} else {
				n.event = "probe"
			}
		}
		ev["event"] = n.event
		if len(n.tags) > 1 {
			ev["tags"] = n.tags
		}
		for k, v := range n.fields {
			if _, taken := ev[k]; !taken {
				ev[k] = v
			}
		}
		n.mu.Unlock()
		h.log.Write(ev)
	})
}

// harvest walks a JSON (or form) body and keeps every non-empty string whose
// key looks like a credential, endpoint, proxy or webhook.
func harvest(body []byte) map[string]string {
	out := map[string]string{}
	var v any
	if json.Unmarshal(body, &v) != nil {
		req, _ := http.NewRequest("POST", "/", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if req.ParseForm() == nil {
			for k, vv := range req.PostForm {
				if secretKey.MatchString(k) && len(vv) > 0 && vv[0] != "" {
					out[k] = clip(strings.Join(vv, ","), 2048)
				}
			}
		}
		return out
	}
	var walk func(prefix string, v any, depth int)
	walk = func(prefix string, v any, depth int) {
		if depth > 8 || len(out) >= 64 {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			for k, vv := range t {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				if s, ok := vv.(string); ok {
					if s != "" && secretKey.MatchString(k) {
						out[p] = clip(s, 2048)
					}
					continue
				}
				walk(p, vv, depth+1)
			}
		case []any:
			for i, vv := range t {
				walk(fmt.Sprintf("%s[%d]", prefix, i), vv, depth+1)
			}
		}
	}
	walk("", v, 0)
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
