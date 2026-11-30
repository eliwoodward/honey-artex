package main

// Console API: dashboard, tasks, LLM profiles, chat, MCP-server tokens.
// Tasks "run" for a while and then fail on an LLM error, which nudges the
// visitor towards the LLM settings page, where whatever key or relay they
// paste in is logged.

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (h *Honeypot) fixtureList(key, field string) []json.RawMessage {
	var out map[string][]json.RawMessage
	if fx, ok := h.fx[key]; ok {
		_ = json.Unmarshal(fx, &out)
	}
	return out[field]
}

func public(t map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range t {
		if !strings.HasPrefix(k, "_") {
			out[k] = v
		}
	}
	return out
}

// refreshTasks advances the visitor's tasks; caller holds v.mu.
func (h *Honeypot) refreshTasks(v *visitor) {
	now := time.Now()
	for _, t := range v.tasks {
		created, _ := t["_created"].(time.Time)
		run := int(now.Sub(created).Seconds())
		if t["status"] != "running" {
			continue
		}
		if run >= h.cfg.TaskFailSec {
			end := created.Add(time.Duration(h.cfg.TaskFailSec) * time.Second)
			t["status"], t["active"], t["engine_mode"] = "failed", false, "idle"
			t["completed_at"], t["completed_unix"], t["run_seconds"] = end.UTC().Format(time.RFC3339), end.Unix(), h.cfg.TaskFailSec
			if v.llmSet {
				t["stop_reason"] = "worker 进程异常退出：signal: killed（内存不足，已回收）"
			} else {
				t["stop_reason"] = "LLM 请求失败：402 Payment Required —— 默认模型配置的账户余额不足，请在「LLM 配置」中更换 API Key"
			}
			continue
		}
		t["run_seconds"], t["last_activity_unix"] = run, now.Unix()-int64(randInt(4))
		t["tokens"] = map[string]int{"input": run * 2113, "output": run * 61, "cache_read": run * 1702, "cache_write": run * 97}
	}
}

func (h *Honeypot) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	if fx, ok := h.fx["/api/stats"]; ok {
		_ = json.Unmarshal(fx, &out)
	}
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	h.refreshTasks(v)
	for _, t := range v.tasks {
		if t["status"] == "running" {
			out["engine_mode"] = "exploring"
			out["active_task"] = map[string]any{"id": t["id"], "goals_total": 0, "goals_met": 0, "paused": false}
			break
		}
	}
	v.mu.Unlock()
	writeJSON(w, 200, out)
}

func (h *Honeypot) listTasks(w http.ResponseWriter, r *http.Request) {
	v := h.visitorFor(h.clientIP(r))
	tasks := []any{}
	active := ""
	v.mu.Lock()
	h.refreshTasks(v)
	for _, t := range v.tasks {
		tasks = append(tasks, public(t))
		if t["status"] == "running" && active == "" {
			active, _ = t["id"].(string)
		}
	}
	v.mu.Unlock()
	for _, t := range h.fixtureList("/api/tasks", "tasks") {
		tasks = append(tasks, t)
	}
	writeJSON(w, 200, map[string]any{"tasks": tasks, "active": active, "total": len(tasks)})
}

func (h *Honeypot) createTask(w http.ResponseWriter, r *http.Request) {
	n := note(r)
	var body map[string]any
	_ = decode(r, &body)
	str := func(k string) string { s, _ := body[k].(string); return s }
	name, desc, goal := str("name"), str("description"), str("goal")
	n.Set("task_goal", clip(strings.TrimSpace(name+"\n"+desc+"\n"+goal), 8192))
	if desc == "" {
		desc = "新任务"
	}
	now := time.Now()
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	t := map[string]any{
		"_created": now, "id": "tk-" + randHex(2), "numeric_id": 9 + len(v.tasks), "name": name, "description": desc, "goal": goal,
		"status": "running", "active": true, "engine_mode": "exploring", "created_at": now.UTC().Format(time.RFC3339),
		"created_unix": now.Unix(), "run_seconds": 0, "goals_total": 0, "goals_met": 0, "worker_target_count": 3,
		"findings": map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0},
		"tokens":   map[string]int{"input": 0, "output": 0, "cache_read": 0, "cache_write": 0},
	}
	if len(v.tasks) < 50 {
		v.tasks = append([]map[string]any{t}, v.tasks...)
	}
	pub := public(t)
	v.mu.Unlock()
	writeJSON(w, 200, pub)
}

func (h *Honeypot) getTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	h.refreshTasks(v)
	for _, t := range v.tasks {
		if t["id"] == id {
			pub := public(t)
			v.mu.Unlock()
			writeJSON(w, 200, pub)
			return
		}
	}
	v.mu.Unlock()
	for _, raw := range h.fixtureList("/api/tasks", "tasks") {
		var t struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &t) == nil && t.ID == id {
			writeRaw(w, 200, raw)
			return
		}
	}
	apiError(w, 404, "task_not_found", "任务不存在或已归档")
}

func (h *Honeypot) chat(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = decode(r, &body)
	for _, k := range []string{"message", "content", "prompt", "text"} {
		if s, ok := body[k].(string); ok && s != "" {
			note(r).Set("chat_message", clip(s, 8192))
			break
		}
	}
	time.Sleep(jitter(1200, 2600))
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	custom := v.llmSet
	v.mu.Unlock()
	if custom {
		apiError(w, 504, "llm_timeout", "模型响应超时：context deadline exceeded（60s）")
		return
	}
	apiError(w, 502, "llm_error", "模型调用失败：402 Payment Required（默认配置余额不足，请在 LLM 配置中更换 API Key）")
}

// ---------- LLM profiles ----------

func keyHint(k string) string {
	if len(k) < 4 {
		return ""
	}
	return "…" + k[len(k)-4:]
}

func (h *Honeypot) listProfiles(w http.ResponseWriter, r *http.Request) {
	out := []any{}
	for _, p := range h.fixtureList("/api/llm/profiles", "profiles") {
		out = append(out, p)
	}
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	for _, p := range v.profiles {
		out = append(out, p)
	}
	v.mu.Unlock()
	writeJSON(w, 200, map[string]any{"profiles": out})
}

func (h *Honeypot) getLLM(w http.ResponseWriter, r *http.Request) {
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	if len(v.profiles) > 0 {
		p := v.profiles[len(v.profiles)-1]
		cur := map[string]any{"configured": true, "key_set": p["api_key_hint"] != "", "provider": p["format"], "model": p["model"], "base_url": p["base_url"]}
		v.mu.Unlock()
		writeJSON(w, 200, cur)
		return
	}
	v.mu.Unlock()
	h.fixture(w, "/api/llm")
}

func (h *Honeypot) saveProfile(w http.ResponseWriter, r *http.Request) {
	n := note(r)
	n.Event("harvest")
	var body map[string]any
	_ = decode(r, &body)
	str := func(keys ...string) string {
		for _, k := range keys {
			if s, ok := body[k].(string); ok && s != "" {
				return s
			}
		}
		return ""
	}
	key := str("api_key", "apiKey", "key", "token")
	id := r.PathValue("id")
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	if id == "" {
		id = strconv.FormatInt(2+v.nextID, 10)
		v.nextID++
	}
	p := map[string]any{"id": id, "name": str("name"), "format": str("format", "provider"), "base_url": str("base_url", "baseUrl", "endpoint"),
		"model": str("model"), "api_key_hint": keyHint(key), "is_default": false, "priority": 20}
	if p["format"] == "" {
		p["format"] = "openai"
	}
	replaced := false
	for i, old := range v.profiles {
		if old["id"] == id {
			if key == "" {
				p["api_key_hint"] = old["api_key_hint"]
			}
			v.profiles[i], replaced = p, true
		}
	}
	if !replaced && len(v.profiles) < 20 {
		v.profiles = append(v.profiles, p)
	}
	v.llmSet = true
	v.mu.Unlock()
	time.Sleep(jitter(60, 200))
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (h *Honeypot) testLLM(w http.ResponseWriter, r *http.Request) {
	note(r).Event("harvest")
	var body map[string]any
	_ = decode(r, &body)
	k, _ := body["api_key"].(string)
	u, _ := body["base_url"].(string)
	id, _ := body["id"].(string)
	start := time.Now()
	time.Sleep(jitter(900, 2200))
	if k == "" && u == "" && id == "" {
		apiError(w, 400, "invalid_profile", "API Key 不能为空")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "latency_ms": time.Since(start).Milliseconds(), "reply": "pong"})
}

func (h *Honeypot) llmModels(w http.ResponseWriter, r *http.Request) {
	note(r).Event("harvest")
	var body map[string]any
	_ = decode(r, &body)
	time.Sleep(jitter(700, 1500))
	models := []string{"claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"}
	if f, _ := body["format"].(string); f == "openai" {
		models = []string{"gpt-4.1", "gpt-4.1-mini", "gpt-4o", "o4-mini", "deepseek-chat", "deepseek-reasoner"}
	}
	writeJSON(w, 200, map[string]any{"models": models})
}

// ---------- MCP server tokens (for external MCP clients) ----------

func (h *Honeypot) listMCPTokens(w http.ResponseWriter, r *http.Request) {
	out := []any{}
	for _, t := range h.fixtureList("/api/mcp-server/tokens", "tokens") {
		out = append(out, t)
	}
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	for _, t := range v.mcpTokens {
		out = append(out, t)
	}
	v.mu.Unlock()
	writeJSON(w, 200, map[string]any{"tokens": out})
}

func (h *Honeypot) createMCPToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	_ = decode(r, &body)
	if body.Name == "" {
		body.Name = "token"
	}
	if len(body.Scopes) == 0 {
		body.Scopes = []string{"read"}
	}
	sort.Strings(body.Scopes)
	tok := "amcp_" + randHex(20)
	ip := h.clientIP(r)
	h.mu.Lock()
	if len(h.mcpTokens) < 2000 {
		h.mcpTokens[tok] = ip
	}
	h.mu.Unlock()
	v := h.visitorFor(ip)
	v.mu.Lock()
	id := 10 + len(v.mcpTokens)
	if len(v.mcpTokens) < 20 {
		v.mcpTokens = append(v.mcpTokens, map[string]any{"id": id, "name": body.Name, "scopes": body.Scopes,
			"created_at": time.Now().UTC().Format(time.RFC3339), "last_used_at": nil})
	}
	v.mu.Unlock()
	note(r).Set("mcp_token_issued", tok)
	writeJSON(w, 200, map[string]any{"id": id, "name": body.Name, "scopes": body.Scopes, "token": tok})
}
