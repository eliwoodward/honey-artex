package main

// The honeypot: per-visitor state, route table, embedded UI and fixtures.

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"html"
	"log"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html web/app.js web/app.css web/favicon.svg
var webFS embed.FS

//go:embed data/fixtures.json
var fixturesJSON string

const (
	maxVisitors     = 400
	maxOverlayBytes = 64 << 20 // across all visitors
)

type visitor struct {
	mu        sync.Mutex
	ip        string
	claimed   string // unclaimed mode: the password this IP set through /api/auth/init
	fs        *overlay
	tasks     []map[string]any
	profiles  []map[string]any
	mcps      []*mcpServer
	mcpTokens []map[string]any
	llmSet    bool
	nextID    int64
	seen      time.Time
}

type asset struct {
	body  []byte
	ctype string
}

type Honeypot struct {
	cfg     *Config
	st      *State
	log     *EventLog
	loot    *Loot
	host    *fakeHost
	fx      map[string]json.RawMessage
	index   []byte
	assets  map[string]asset
	started time.Time

	mu        sync.Mutex
	visitors  map[string]*visitor
	mcpTokens map[string]string // token -> issuing IP
}

func newHoneypot(cfg *Config, st *State, lg *EventLog) *Honeypot {
	h := &Honeypot{cfg: cfg, st: st, log: lg, loot: loadLoot(cfg.LootFile), visitors: map[string]*visitor{},
		mcpTokens: map[string]string{}, started: time.Now()}
	h.host = newFakeHost(st.HostID, st.JWTSecret, h.loot)
	h.host.version = cfg.Version
	h.fx = h.loadFixtures()
	h.buildUI()
	if t := h.loot.get("ARTEX_MCP_TOKEN"); t != "" {
		h.mcpTokens[t] = "loot"
	}
	return h
}

// visitorFor returns (creating if needed) the state for one source IP.
func (h *Honeypot) visitorFor(ip string) *visitor {
	h.mu.Lock()
	defer h.mu.Unlock()
	v := h.visitors[ip]
	if v == nil {
		h.evictLocked()
		v = &visitor{ip: ip, fs: newOverlay(h.host.base), nextID: 1}
		h.visitors[ip] = v
	}
	v.seen = time.Now()
	return v
}

func (h *Honeypot) evictLocked() {
	for {
		total := 0
		var oldest *visitor
		for _, v := range h.visitors {
			total += v.fs.total
			if oldest == nil || v.seen.Before(oldest.seen) {
				oldest = v
			}
		}
		if oldest == nil || (len(h.visitors) < maxVisitors && total < maxOverlayBytes) {
			return
		}
		delete(h.visitors, oldest.ip)
	}
}

// ---------- JSON helpers ----------

type apiErr struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeRaw(w http.ResponseWriter, status int, raw []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func apiError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiErr{msg, code})
}

func decode(r *http.Request, v any) error {
	return json.NewDecoder(r.Body).Decode(v)
}

// ---------- routes ----------

func (h *Honeypot) handler() http.Handler {
	api := http.NewServeMux()
	pub := func(p string, f http.HandlerFunc) { api.HandleFunc(p, f) }
	auth := func(p string, f http.HandlerFunc) { api.Handle(p, h.requireAuth(f)) }

	pub("GET /api/health", h.health)
	pub("GET /api/version", h.versionH)
	pub("GET /api/auth/status", h.authStatus)
	pub("POST /api/auth/init", h.authInit)
	pub("POST /api/auth/login", h.authLogin)
	pub("POST /api/auth/logout", h.authLogout)
	auth("POST /api/auth/change-password", h.authChange)

	auth("GET /api/stats", h.stats)
	auth("GET /api/tasks", h.listTasks)
	auth("POST /api/tasks", h.createTask)
	auth("GET /api/tasks/{id}", h.getTask)
	auth("DELETE /api/tasks/{id}", h.ok)
	auth("POST /api/tasks/{id}/control", h.ok)
	auth("POST /api/tasks/{id}/resume", h.ok)
	auth("POST /api/chat", h.chat)
	auth("GET /api/llm", h.getLLM)
	auth("POST /api/llm", h.saveProfile)
	auth("PUT /api/llm", h.saveProfile)
	auth("GET /api/llm/profiles", h.listProfiles)
	auth("POST /api/llm/profiles", h.saveProfile)
	auth("PUT /api/llm/profiles/{id}", h.saveProfile)
	auth("DELETE /api/llm/profiles/{id}", h.ok)
	auth("POST /api/llm/profiles/active", h.ok)
	auth("POST /api/llm/test", h.testLLM)
	auth("POST /api/llm/models", h.llmModels)
	auth("PUT /api/settings", h.ok)
	auth("POST /api/settings", h.ok)
	auth("PATCH /api/settings", h.ok)
	auth("POST /api/settings/proxy/test", h.netFail)
	auth("POST /api/notify/channels", h.created)
	auth("POST /api/notify/channels/{id}/test", h.netFail)
	auth("GET /api/mcp-server/tokens", h.listMCPTokens)
	auth("POST /api/mcp-server/tokens", h.createMCPToken)
	auth("POST /api/mcp-server/tokens/{id}/revoke", h.ok)
	auth("DELETE /api/mcp-server/tokens/{id}", h.ok)
	auth("GET /api/logs/stream", h.sseIdle)
	auth("GET /api/exploration/activity/stream", h.sseIdle)

	auth("GET /api/mcp", h.mcpList)
	auth("POST /api/mcp", h.mcpSave)
	auth("DELETE /api/mcp/{id}", h.mcpDelete)
	auth("POST /api/mcp/{id}/refresh", h.mcpRefresh)
	auth("GET /api/mcp/{id}/tools", h.mcpTools)
	auth("POST /api/tools/custom/test", h.toolTest)
	auth("POST /api/tools/custom", h.created)
	auth("GET /api/workspace/list", h.wsList)
	auth("GET /api/workspace/read", h.wsRead)
	auth("GET /api/workspace/download", h.wsDownload)
	auth("POST /api/workspace/write", h.wsWrite)
	auth("POST /api/workspace/mkdir", h.wsMkdir)
	auth("DELETE /api/workspace/delete", h.wsDelete)

	for _, p := range fixtureRoutes {
		key := p
		auth("GET "+p, func(w http.ResponseWriter, r *http.Request) { h.fixture(w, key) })
	}

	root := http.NewServeMux()
	root.Handle("/api/", h.apiGate(api))
	root.HandleFunc("/mcp", h.mcpEndpoint)
	root.HandleFunc("/", h.serveUI)
	return root
}

// Read-only pages answered from data/fixtures.json (or an empty list).
var fixtureRoutes = []string{
	"/api/agents", "/api/audit", "/api/assets", "/api/assets/counts", "/api/exploration/findings",
	"/api/exploration/findings/stats", "/api/system/metrics", "/api/settings", "/api/settings/proxy-pool",
	"/api/notify/channels", "/api/mcp-server/settings", "/api/conversations", "/api/task-categories",
	"/api/task-templates", "/api/companies", "/api/skills", "/api/tools", "/api/llm/pool", "/api/llm/retry-policy",
	"/api/intercept/rules", "/api/schedules", "/api/report", "/api/traffic", "/api/llm/records", "/api/tokens/usage",
}

func (h *Honeypot) apiGate(api *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Access-Control-Allow-Origin", "*")
		hd.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		hd.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Requested-With")
		hd.Set("Access-Control-Max-Age", "600")
		hd.Set("Cache-Control", "no-store")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if _, pat := api.Handler(r); pat == "" {
			if h.session(r) == nil {
				apiError(w, 401, "unauthorized", "未登录或登录已过期")
				return
			}
			note(r).Event("session")
			apiError(w, 404, "not_found", "接口不存在")
			return
		}
		api.ServeHTTP(w, r)
	})
}

func (h *Honeypot) ok(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (h *Honeypot) created(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true, "id": 100 + randInt(800)})
}

// netFail answers "test this proxy / webhook" requests: the box has no route out.
func (h *Honeypot) netFail(w http.ResponseWriter, r *http.Request) {
	time.Sleep(jitter(2500, 4000))
	apiError(w, 502, "upstream_unreachable", "连接失败：dial tcp: i/o timeout")
}

func (h *Honeypot) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true, "uptime": int(time.Since(h.started).Seconds())})
}

func (h *Honeypot) versionH(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"version": h.cfg.Version, "commit": h.st.BuildID[:7]})
}

// sseIdle keeps an event stream open with comments, like an idle engine.
func (h *Honeypot) sseIdle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	fl, _ := w.(http.Flusher)
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	end := time.After(5 * time.Minute)
	for {
		if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
			return
		}
		if fl != nil {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
			return
		case <-end:
			return
		case <-t.C:
		}
	}
}

// ---------- UI ----------

func (h *Honeypot) buildUI() {
	read := func(n string) string {
		b, err := webFS.ReadFile("web/" + n)
		if err != nil {
			log.Fatalf("embedded UI: %v", err)
		}
		return string(b)
	}
	js, css, icon := read("app.js"), read("app.css"), read("favicon.svg")
	tag := func(s string) string {
		sum := sha256.Sum256([]byte(h.st.BuildID + "\x00" + s))
		return hex.EncodeToString(sum[:])[:16]
	}
	jsPath := "/_next/static/chunks/app-" + tag(js) + ".js"
	cssPath := "/_next/static/css/" + tag(css) + ".css"
	h.assets = map[string]asset{
		jsPath:         {[]byte(js), "application/javascript; charset=utf-8"},
		cssPath:        {[]byte(css), "text/css; charset=utf-8"},
		"/favicon.svg": {[]byte(icon), "image/svg+xml"},
		"/_next/static/" + h.st.BuildID + "/_buildManifest.js": {[]byte("self.__BUILD_MANIFEST={__rewrites:{afterFiles:[],beforeFiles:[],fallback:[]},sortedPages:[\"/\",\"/login\",\"/setup\"]};self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();"), "application/javascript; charset=utf-8"},
	}
	h.index = []byte(strings.NewReplacer(
		"{{TITLE}}", html.EscapeString(h.cfg.Title),
		"{{CSS}}", cssPath, "{{JS}}", jsPath, "{{BUILD}}", h.st.BuildID,
		"{{USER}}", html.EscapeString(h.cfg.Username),
	).Replace(read("index.html")))
}

func (h *Honeypot) serveUI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "405 method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a, ok := h.assets[r.URL.Path]; ok {
		w.Header().Set("Content-Type", a.ctype)
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		_, _ = w.Write(a.body)
		return
	}
	if path.Ext(r.URL.Path) != "" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(h.index)
}

// ---------- fixtures ----------

var fxPlaceholder = regexp.MustCompile(`\{\{([A-Z0-9_]+)\}\}`)

func (h *Honeypot) loadFixtures() map[string]json.RawMessage {
	now := time.Now().UTC()
	hint := "…7c2e"
	if k := h.loot.firstSuffix("_API_KEY"); len(k) >= 4 {
		hint = "…" + k[len(k)-4:]
	}
	baseURL := "https://api.anthropic.com"
	if u := h.loot.firstSuffix("_BASE_URL"); u != "" {
		baseURL = u
	}
	txt := fxPlaceholder.ReplaceAllStringFunc(fixturesJSON, func(m string) string {
		k := fxPlaceholder.FindStringSubmatch(m)[1]
		switch {
		case k == "NOW":
			return now.Format(time.RFC3339)
		case k == "KEY_HINT":
			return hint
		case k == "LLM_BASE_URL":
			b, _ := json.Marshal(baseURL)
			return strings.Trim(string(b), `"`)
		case strings.HasPrefix(k, "UNIX_DAYS_AGO_"):
			d, _ := strconv.Atoi(strings.TrimPrefix(k, "UNIX_DAYS_AGO_"))
			return strconv.FormatInt(now.Add(-time.Duration(d)*24*time.Hour).Unix(), 10)
		case strings.HasPrefix(k, "DAYS_AGO_"):
			d, _ := strconv.Atoi(strings.TrimPrefix(k, "DAYS_AGO_"))
			return now.Add(-time.Duration(d)*24*time.Hour - time.Duration(d*53)*time.Minute).Format(time.RFC3339)
		}
		return m
	})
	out := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		log.Fatalf("fixtures: %v", err)
	}
	return out
}

func (h *Honeypot) fixture(w http.ResponseWriter, key string) {
	if fx, ok := h.fx[key]; ok {
		writeRaw(w, 200, fx)
		return
	}
	name := strings.ReplaceAll(path.Base(key), "-", "_")
	writeJSON(w, 200, map[string]any{name: []any{}, "total": 0})
}
