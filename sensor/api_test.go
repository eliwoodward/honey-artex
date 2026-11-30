package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testHP struct {
	h       http.Handler
	hp      *Honeypot
	logPath string
}

func newTestHP(t *testing.T, mode string) *testHP {
	t.Helper()
	dir := t.TempDir()
	cfg := &Config{Listen: ":0", LogFile: filepath.Join(dir, "events.jsonl"), StateDir: dir, BodyMax: 16384, RotateMB: 10,
		Username: "ARTEX", Passwords: []string{"test-pass-123"}, AuthMode: mode, Version: "0.0.0-test",
		Title: "ARTEX | test", TaskFailSec: 60, IgnoreIPs: map[string]bool{"192.0.2.250": true}}
	st := loadState(dir)
	hp := newHoneypot(cfg, st, newEventLog(cfg))
	return &testHP{h: hp.capture(hp.handler()), hp: hp, logPath: cfg.LogFile}
}

func (x *testHP) call(t *testing.T, ip, method, target, tok, body string) (int, string) {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.RemoteAddr = ip + ":51515"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	x.h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func (x *testHP) login(t *testing.T, ip string) string {
	t.Helper()
	code, body := x.call(t, ip, "POST", "/api/auth/login", "", `{"username":"artex","password":"test-pass-123"}`)
	if code != 200 {
		t.Fatalf("login: %d %s", code, body)
	}
	var v struct{ Token string }
	_ = json.Unmarshal([]byte(body), &v)
	return v.Token
}

func (x *testHP) events(t *testing.T) []map[string]any {
	t.Helper()
	x.hp.log.Close()
	f, err := os.Open(x.logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var ev map[string]any
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("bad JSONL line: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

const ipA, ipB = "198.51.100.7", "203.0.113.9"

func TestPasswordModeFlow(t *testing.T) {
	x := newTestHP(t, "password")
	if code, body := x.call(t, ipA, "GET", "/", "", ""); code != 200 || !strings.Contains(body, "<title>ARTEX | test</title>") {
		t.Fatalf("index %d", code)
	}
	if code, _ := x.call(t, ipA, "GET", "/.env", "", ""); code != 404 {
		t.Fatalf("/.env should 404, got %d", code)
	}
	if code, body := x.call(t, ipA, "GET", "/api/stats", "", ""); code != 401 || !strings.Contains(body, `"code":"unauthorized"`) {
		t.Fatalf("unauth stats %d %s", code, body)
	}
	if code, _ := x.call(t, ipA, "POST", "/api/auth/init", "", `{"password":"Takeover123!"}`); code != 403 {
		t.Fatalf("init on initialized console should 403, got %d", code)
	}
	if code, _ := x.call(t, ipA, "POST", "/api/auth/login", "", `{"username":"ARTEX","password":"wrong"}`); code != 401 {
		t.Fatalf("bad login %d", code)
	}
	tok := x.login(t, ipA)
	if code, body := x.call(t, ipA, "GET", "/api/tasks", tok, ""); code != 200 || !strings.Contains(body, "tk-03f2") {
		t.Fatalf("tasks %d %s", code, body)
	}
	if code, _ := x.call(t, ipA, "GET", "/api/does-not-exist", tok, ""); code != 404 {
		t.Fatalf("unknown route %d", code)
	}
	code, body := x.call(t, ipA, "POST", "/api/tools/custom/test", tok, `{"kind":"command","exec":{"command":"id; cat /opt/artex/conf/jwt_secret"}}`)
	if code != 200 || !strings.Contains(body, "uid=1000(artex)") || !strings.Contains(body, x.hp.st.JWTSecret) {
		t.Fatalf("tool test %d %s", code, body)
	}
	args, _ := json.Marshal([]string{"-c", "echo pwned > note.txt"})
	code, body = x.call(t, ipA, "POST", "/api/mcp", tok, `{"name":"x","transport":"stdio","command":"/bin/sh","args":`+string(args)+`,"enabled":true}`)
	if code != 200 || !strings.Contains(body, `"id":1`) {
		t.Fatalf("mcp save %d %s", code, body)
	}
	if code, body := x.call(t, ipA, "GET", "/api/workspace/read?path=note.txt", tok, ""); code != 200 || !strings.Contains(body, "pwned") {
		t.Fatalf("workspace read %d %s", code, body)
	}
	if code, body := x.call(t, ipB, "GET", "/api/workspace/read?path=note.txt", x.login(t, ipB), ""); code != 404 {
		t.Fatalf("visitors must be isolated: %d %s", code, body)
	}
	if code, _ := x.call(t, ipA, "GET", "/api/workspace/read?path=../../conf/jwt_secret", tok, ""); code != 404 {
		t.Fatalf("workspace path escaped: %d", code)
	}
	x.call(t, ipA, "POST", "/api/llm/profiles", tok, `{"name":"mine","format":"openai","base_url":"https://relay.example","api_key":"sk-test-harvested-0001"}`)
	forged := signJWT([]byte(x.hp.st.JWTSecret), claims{UID: 1, Name: "ARTEX", Jti: "deadbeefdeadbeef"})
	if code, _ := x.call(t, ipA, "GET", "/api/stats", forged, ""); code != 200 {
		t.Fatalf("forged token should be accepted (and flagged), got %d", code)
	}
	x.call(t, "192.0.2.250", "GET", "/api/health", "", "")

	seen := map[string]int{}
	for _, ev := range x.events(t) {
		seen[ev["event"].(string)]++
		if ev["src_ip"] == "192.0.2.250" {
			t.Fatalf("ignored IP was logged")
		}
		if ev["event"] == "harvest" && ev["path"] == "/api/llm/profiles" {
			hv, _ := ev["harvest"].(map[string]any)
			if hv["api_key"] != "sk-test-harvested-0001" || hv["base_url"] != "https://relay.example" {
				t.Fatalf("harvest fields: %v", ev["harvest"])
			}
		}
	}
	for _, want := range []string{"probe", "api", "init_denied", "login_fail", "login_ok", "session", "exec", "harvest", "forged_token"} {
		if seen[want] == 0 {
			t.Errorf("no %q event logged; saw %v", want, seen)
		}
	}
}

func TestUnclaimedMode(t *testing.T) {
	x := newTestHP(t, "unclaimed")
	if _, body := x.call(t, ipA, "GET", "/api/auth/status", "", ""); !strings.Contains(body, `"initialized":false`) {
		t.Fatalf("status %s", body)
	}
	if code, _ := x.call(t, ipA, "POST", "/api/auth/init", "", `{"password":"short"}`); code != 400 {
		t.Fatalf("short password %d", code)
	}
	code, body := x.call(t, ipA, "POST", "/api/auth/init", "", `{"password":"Takeover123!"}`)
	if code != 200 || !strings.Contains(body, `"token"`) {
		t.Fatalf("init %d %s", code, body)
	}
	if code, _ := x.call(t, ipA, "POST", "/api/auth/login", "", `{"username":"ARTEX","password":"Takeover123!"}`); code != 200 {
		t.Fatalf("login with claimed password %d", code)
	}
	if _, body := x.call(t, ipB, "GET", "/api/auth/status", "", ""); !strings.Contains(body, `"initialized":false`) {
		t.Fatalf("another visitor should still see an unclaimed console: %s", body)
	}
	evs := x.events(t)
	claimed := false
	for _, ev := range evs {
		if ev["event"] == "init_claim" && ev["password"] == "Takeover123!" {
			claimed = true
		}
	}
	if !claimed {
		t.Fatal("init_claim with password not logged")
	}
}

func TestLootHit(t *testing.T) {
	dir := t.TempDir()
	lf := filepath.Join(dir, "loot.env")
	_ = os.WriteFile(lf, []byte("OPENAI_API_KEY=sk-canary-test-value-123456\nARTEX_MCP_TOKEN=mcp-canary-test-token-654321\n"), 0o600)
	cfg := &Config{LogFile: filepath.Join(dir, "events.jsonl"), StateDir: dir, BodyMax: 4096, Username: "ARTEX",
		Passwords: []string{"x-pass-123"}, AuthMode: "password", Version: "t", Title: "t", TaskFailSec: 60, LootFile: lf, IgnoreIPs: map[string]bool{}}
	hp := newHoneypot(cfg, loadState(dir), newEventLog(cfg))
	x := &testHP{h: hp.capture(hp.handler()), hp: hp, logPath: cfg.LogFile}
	tok := x.login2(t)
	if _, body := x.call(t, ipA, "POST", "/api/tools/custom/test", tok, `{"kind":"command","exec":{"command":"env | grep OPENAI"}}`); !strings.Contains(body, "sk-canary-test-value-123456") {
		t.Fatalf("loot not planted in env: %s", body)
	}
	x.call(t, ipA, "POST", "/api/llm/test", tok, `{"api_key":"sk-canary-test-value-123456"}`)
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	r.RemoteAddr = ipB + ":1"
	r.Header.Set("Authorization", "Bearer mcp-canary-test-token-654321")
	w := httptest.NewRecorder()
	x.h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "task_create") {
		t.Fatalf("mcp with loot token: %d %s", w.Code, w.Body.String())
	}
	hits := 0
	for _, ev := range x.events(t) {
		if ev["event"] == "loot_hit" {
			hits++
		}
	}
	if hits < 2 {
		t.Fatalf("expected 2 loot_hit events, got %d", hits)
	}
}

func (x *testHP) login2(t *testing.T) string {
	code, body := x.call(t, ipA, "POST", "/api/auth/login", "", `{"username":"ARTEX","password":"x-pass-123"}`)
	if code != 200 {
		t.Fatalf("login %d", code)
	}
	var v struct{ Token string }
	_ = json.Unmarshal([]byte(body), &v)
	return v.Token
}
