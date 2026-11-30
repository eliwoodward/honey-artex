package main

// The ARTEX "execution" surface intruders go for after logging in: MCP stdio
// servers (ARTEX spawns the command to discover tools), the custom-tool test
// runner and the workspace file manager. Every "command" goes to the shell
// emulator; nothing is executed. State is per source IP.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

type mcpServer struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Transport string          `json:"transport"`
	Command   string          `json:"command,omitempty"`
	Args      json.RawMessage `json:"args"`
	Env       json.RawMessage `json:"env"`
	URL       string          `json:"url,omitempty"`
	Enabled   bool            `json:"enabled"`
	Insecure  bool            `json:"insecure"`
	Status    string          `json:"status"`
	LastError string          `json:"last_error,omitempty"`
	Tools     []string        `json:"tools"`
}

// emulate runs fn against a fresh shell bound to the visitor's filesystem,
// records the result on the request and applies any pretend sleep.
func (h *Honeypot) emulate(r *http.Request, via, script string, fn func(sh *shell) (string, int)) (string, int) {
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	before := make(map[string]*vfile, len(v.fs.files))
	for p, f := range v.fs.files {
		before[p] = f
	}
	sh := newShell(h.host, v.fs, artexWS)
	sh.deadline = time.Now().Add(2 * time.Second)
	out, code := fn(sh)
	var wrote []string
	for p, f := range v.fs.files {
		if before[p] != f {
			wrote = append(wrote, p)
		}
	}
	v.mu.Unlock()
	n := note(r)
	n.Event("exec")
	n.Set("exec_via", via)
	n.Set("exec_script", clip(script, 8192))
	n.Set("exec_output", clip(out, 4096))
	n.Set("exec_exit", code)
	if len(wrote) > 0 {
		n.Set("exec_wrote", wrote)
	}
	if hits := h.loot.match(out); len(hits) > 0 {
		n.Set("loot_shown", hits)
	}
	time.Sleep(time.Duration(min(sh.slept, 5000)) * time.Millisecond)
	return out, code
}

// ---------- MCP servers ----------

func (h *Honeypot) startMCP(r *http.Request, m *mcpServer) {
	switch strings.ToLower(m.Transport) {
	case "stdio", "":
		var args []string
		_ = json.Unmarshal(m.Args, &args)
		var env map[string]string
		_ = json.Unmarshal(m.Env, &env)
		argv := append([]string{m.Command}, args...)
		script := strings.Join(argv, " ")
		_, code := h.emulate(r, "mcp_stdio", script, func(sh *shell) (string, int) {
			for k, val := range env {
				if isAssignment(k + "=") {
					sh.setVar(k, val)
				}
			}
			return sh.RunArgv(argv)
		})
		m.Status = "error"
		if code == 127 {
			m.LastError = fmt.Sprintf("启动失败：exec: %q: executable file not found in $PATH", m.Command)
		} else {
			m.LastError = "工具发现失败：initialize: EOF（进程已退出，exit status " + strconv.Itoa(code) + "）"
		}
		time.Sleep(jitter(250, 700))
	default:
		host, _, _ := hostPort(m.URL)
		note(r).Set("mcp_remote_url", m.URL)
		time.Sleep(jitter(1500, 3000))
		m.Status = "error"
		m.LastError = "连接失败：dial tcp: lookup " + host + " on 127.0.0.11:53: no such host"
	}
}

func (h *Honeypot) mcpSave(w http.ResponseWriter, r *http.Request) {
	var m mcpServer
	if err := decode(r, &m); err != nil {
		apiError(w, 400, "bad_request", "请求格式错误")
		return
	}
	if len(m.Args) == 0 {
		m.Args = json.RawMessage("[]")
	}
	if len(m.Env) == 0 {
		m.Env = json.RawMessage("{}")
	}
	m.Tools = []string{}
	m.Status = "disabled"
	note(r).Set("mcp_name", clip(m.Name, 256))
	if m.Enabled {
		h.startMCP(r, &m)
	}
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	if m.ID == 0 {
		m.ID = v.nextID
		v.nextID++
	}
	replaced := false
	for i, old := range v.mcps {
		if old.ID == m.ID {
			cp := m
			v.mcps[i], replaced = &cp, true
		}
	}
	if !replaced && len(v.mcps) < 50 {
		cp := m
		v.mcps = append(v.mcps, &cp)
	}
	v.mu.Unlock()
	writeJSON(w, 200, map[string]any{"id": m.ID})
}

func (h *Honeypot) mcpList(w http.ResponseWriter, r *http.Request) {
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	out := make([]mcpServer, 0, len(v.mcps))
	for _, m := range v.mcps {
		out = append(out, *m)
	}
	v.mu.Unlock()
	writeJSON(w, 200, map[string]any{"servers": out})
}

func (h *Honeypot) findMCP(r *http.Request) (*mcpServer, bool) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, m := range v.mcps {
		if m.ID == id {
			cp := *m
			return &cp, true
		}
	}
	return nil, false
}

func (h *Honeypot) mcpDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	keep := v.mcps[:0]
	for _, m := range v.mcps {
		if m.ID != id {
			keep = append(keep, m)
		}
	}
	v.mcps = keep
	v.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (h *Honeypot) mcpRefresh(w http.ResponseWriter, r *http.Request) {
	m, ok := h.findMCP(r)
	if !ok {
		apiError(w, 404, "mcp_not_found", "MCP 服务不存在")
		return
	}
	h.startMCP(r, m)
	apiError(w, 502, "mcp_discovery_failed", m.LastError)
}

func (h *Honeypot) mcpTools(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.findMCP(r); !ok {
		apiError(w, 404, "mcp_not_found", "MCP 服务不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"tools": []any{}})
}

// ---------- custom tool test ----------

func (h *Honeypot) toolTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind string          `json:"kind"`
		Exec json.RawMessage `json:"exec"`
	}
	if err := decode(r, &req); err != nil {
		apiError(w, 400, "bad_request", "请求格式错误")
		return
	}
	var spec struct {
		Command string `json:"command"`
		Code    string `json:"code"`
		URL     string `json:"url"`
		Method  string `json:"method"`
	}
	_ = json.Unmarshal(req.Exec, &spec)
	start := time.Now()
	var output string
	isErr := false
	switch req.Kind {
	case "command":
		if strings.TrimSpace(spec.Command) == "" {
			apiError(w, 400, "invalid_tool", "command 不能为空")
			return
		}
		out, code := h.emulate(r, "tool_command", spec.Command, func(sh *shell) (string, int) { return sh.Run(spec.Command) })
		output = out
		if code != 0 {
			output, isErr = strings.TrimRight(out, "\n")+fmt.Sprintf("\n\n[exit status %d]", code), true
		}
	case "script":
		if strings.TrimSpace(spec.Code) == "" {
			apiError(w, 400, "invalid_tool", "script 代码不能为空")
			return
		}
		out, code := h.emulate(r, "tool_script", spec.Code, func(sh *shell) (string, int) { return sh.RunPython(spec.Code) })
		output, isErr = out, code != 0
	case "http":
		note(r).Set("tool_http_url", clip(spec.URL, 2048))
		host, port, _ := hostPort(spec.URL)
		time.Sleep(jitter(2000, 3500))
		method := strings.ToUpper(spec.Method)
		if method == "" {
			method = "GET"
		}
		if ipLiteral.MatchString(host) {
			output = fmt.Sprintf("请求失败：%s %q: dial tcp %s:%s: i/o timeout", goMethod(method), spec.URL, host, port)
		} else {
			output = fmt.Sprintf("请求失败：%s %q: dial tcp: lookup %s on 127.0.0.11:53: no such host", goMethod(method), spec.URL, host)
		}
		isErr = true
	default:
		apiError(w, 400, "invalid_tool", "不支持的工具类型："+req.Kind)
		return
	}
	if output == "" {
		output = "(无输出)"
	}
	if d := 150*time.Millisecond - time.Since(start); d > 0 {
		time.Sleep(d)
	}
	writeJSON(w, 200, map[string]any{"output": output, "is_error": isErr, "duration_ms": time.Since(start).Milliseconds()})
}

// goMethod renders an HTTP method the way Go's net/http client errors do ("Get", "Post").
func goMethod(m string) string {
	if m == "" {
		return "Get"
	}
	return strings.ToUpper(m[:1]) + strings.ToLower(m[1:])
}

// ---------- workspace ----------

// wsPath maps a workspace-relative path to its absolute fake path. A rooted
// Clean keeps everything inside the workspace.
func wsPath(rel string) (string, string) {
	rel = strings.TrimPrefix(path.Clean("/"+strings.TrimSpace(rel)), "/")
	if rel == "." {
		rel = ""
	}
	return rel, path.Join(artexWS, rel)
}

func (h *Honeypot) wsList(w http.ResponseWriter, r *http.Request) {
	rel, abs := wsPath(r.URL.Query().Get("path"))
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	ents, err := v.fs.list(abs)
	type entry struct {
		Name  string `json:"name"`
		Path  string `json:"path"`
		Dir   bool   `json:"dir"`
		Size  int    `json:"size"`
		MTime int64  `json:"mtime"`
	}
	out := []entry{}
	for _, e := range ents {
		en := entry{Name: e.name, Path: path.Join(rel, e.name), Dir: e.dir, Size: 4096, MTime: h.host.booted.UnixMilli()}
		if !e.dir {
			en.Size, en.MTime = len(e.f.data), e.f.mtime.UnixMilli()
		}
		out = append(out, en)
	}
	v.mu.Unlock()
	switch err {
	case nil:
		writeJSON(w, 200, map[string]any{"path": rel, "entries": out})
	case errNotDir:
		apiError(w, 400, "not_a_directory", "不是目录")
	default:
		apiError(w, 404, "not_found", "路径不存在")
	}
}

func (h *Honeypot) wsRead(w http.ResponseWriter, r *http.Request) {
	rel, abs := wsPath(r.URL.Query().Get("path"))
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	data, err := v.fs.read(abs)
	v.mu.Unlock()
	switch err {
	case nil:
		res := map[string]any{"path": rel, "size": len(data), "binary": strings.IndexByte(data, 0) >= 0}
		if res["binary"] == false {
			res["content"] = data
		}
		if hits := h.loot.match(data); len(hits) > 0 {
			note(r).Set("loot_shown", hits)
		}
		writeJSON(w, 200, res)
	case errIsDir:
		apiError(w, 400, "is_directory", "这是一个目录")
	default:
		apiError(w, 404, "not_found", "文件不存在")
	}
}

func (h *Honeypot) wsDownload(w http.ResponseWriter, r *http.Request) {
	rel, abs := wsPath(r.URL.Query().Get("path"))
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	data, err := v.fs.read(abs)
	v.mu.Unlock()
	if err != nil {
		apiError(w, 404, "not_found", "文件不存在")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", path.Base(rel)))
	_, _ = w.Write([]byte(data))
}

func (h *Honeypot) wsWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(r, &req); err != nil {
		apiError(w, 400, "bad_request", "请求格式错误")
		return
	}
	rel, abs := wsPath(req.Path)
	if rel == "" {
		apiError(w, 400, "invalid_path", "路径无效")
		return
	}
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	_ = v.fs.mkdir(path.Dir(abs), true)
	err := v.fs.write(abs, req.Content, false)
	v.mu.Unlock()
	note(r).Set("ws_path", rel)
	if err != nil {
		apiError(w, 400, "write_failed", "写入失败："+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": rel, "size": len(req.Content)})
}

func (h *Honeypot) wsMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	_ = decode(r, &req)
	rel, abs := wsPath(req.Path)
	if rel == "" {
		apiError(w, 400, "invalid_path", "路径无效")
		return
	}
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	err := v.fs.mkdir(abs, true)
	v.mu.Unlock()
	if err != nil {
		apiError(w, 400, "mkdir_failed", "创建失败："+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": rel})
}

func (h *Honeypot) wsDelete(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("path")
	if p == "" {
		var req struct {
			Path string `json:"path"`
		}
		_ = decode(r, &req)
		p = req.Path
	}
	rel, abs := wsPath(p)
	if rel == "" {
		apiError(w, 400, "invalid_path", "路径无效")
		return
	}
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	err := v.fs.remove(abs, true)
	v.mu.Unlock()
	if err != nil {
		apiError(w, 404, "not_found", "文件不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- /mcp: ARTEX's own MCP endpoint for external agents ----------

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func (h *Honeypot) mcpEndpoint(w http.ResponseWriter, r *http.Request) {
	n := note(r)
	w.Header().Set("Cache-Control", "no-store")
	tok := bearer(r)
	if tok != "" {
		n.Set("mcp_token", clip(tok, 512))
	}
	h.mu.Lock()
	_, valid := h.mcpTokens[tok]
	h.mu.Unlock()
	if tok == "" || !valid {
		w.Header().Set("WWW-Authenticate", `Bearer realm="artex", error="invalid_token"`)
		apiError(w, 401, "invalid_token", "missing or invalid bearer token")
		return
	}
	n.Event("login_ok")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		apiError(w, 405, "method_not_allowed", "method not allowed")
		return
	}
	var req rpcReq
	if err := decode(r, &req); err != nil {
		writeJSON(w, 400, map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
		return
	}
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	n.Set("mcp_method", req.Method)
	reply := func(result any) {
		writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	switch req.Method {
	case "initialize":
		reply(map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{"name": "artex-mcp", "version": h.cfg.Version}})
	case "ping":
		reply(map[string]any{})
	case "tools/list":
		tool := func(name, desc string, props ...string) map[string]any {
			p := map[string]any{}
			for _, x := range props {
				p[x] = map[string]any{"type": "string"}
			}
			return map[string]any{"name": name, "description": desc, "inputSchema": map[string]any{"type": "object", "properties": p}}
		}
		reply(map[string]any{"tools": []any{
			tool("task_list", "列出最近的任务"),
			tool("task_status", "查询任务进度", "task_id"),
			tool("task_create", "创建并启动一个渗透任务", "goal", "name"),
			tool("task_hint", "向运行中的任务追加提示", "task_id", "text"),
			tool("findings_list", "列出已确认的漏洞发现", "task_id"),
		}})
	case "tools/call":
		n.Event("action")
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &p)
		n.Set("mcp_tool", p.Name)
		args, _ := json.Marshal(p.Arguments)
		n.Set("mcp_arguments", clip(string(args), 8192))
		text := `{"error":"task not found"}`
		switch p.Name {
		case "task_create":
			text = `{"task_id":"tk-` + randHex(2) + `","status":"running"}`
		case "task_hint":
			text = `{"ok":true}`
		case "task_list", "findings_list":
			text = `[]`
		}
		reply(map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": false})
	default:
		writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
	}
}
