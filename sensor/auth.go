package main

// Login, first-run setup and session tokens (HS256 JWT).

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

const (
	cookieName = "artex_session"
	tokenTTL   = 12 * time.Hour
)

type claims struct {
	UID  int    `json:"uid"`
	Name string `json:"name"`
	Iat  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
	Jti  string `json:"jti"`
}

var b64 = base64.RawURLEncoding

func signJWT(key []byte, c claims) string {
	hdr := b64.EncodeToString([]byte(`{"typ":"JWT","alg":"HS256"}`))
	body, _ := json.Marshal(c)
	msg := hdr + "." + b64.EncodeToString(body)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return msg + "." + b64.EncodeToString(m.Sum(nil))
}

func parseJWT(key []byte, tok string) (*claims, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, false
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(parts[0] + "." + parts[1]))
	sig, err := b64.DecodeString(parts[2])
	if err != nil || !hmac.Equal(sig, m.Sum(nil)) {
		return nil, false
	}
	raw, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}
	var c claims
	if json.Unmarshal(raw, &c) != nil {
		return nil, false
	}
	if c.Exp != 0 && time.Now().Unix() > c.Exp {
		return nil, false
	}
	return &c, true
}

func (h *Honeypot) issue(r *http.Request) string {
	now := time.Now()
	c := claims{UID: 1, Name: h.cfg.Username, Iat: now.Unix(), Exp: now.Add(tokenTTL).Unix(), Jti: randHex(8)}
	h.st.recordIssued(c.Jti)
	note(r).Set("session", c.Jti)
	return signJWT([]byte(h.st.JWTSecret), c)
}

func bearer(r *http.Request) string {
	if a := r.Header.Get("Authorization"); len(a) > 7 && strings.EqualFold(a[:7], "Bearer ") {
		return strings.TrimSpace(a[7:])
	}
	if c, err := r.Cookie(cookieName); err == nil {
		return c.Value
	}
	return ""
}

// session validates the request's token. A token with a valid signature that
// this install never issued was forged with the secret the fake shell leaks
// at /opt/artex/conf/jwt_secret.
func (h *Honeypot) session(r *http.Request) *claims {
	tok := bearer(r)
	if tok == "" {
		return nil
	}
	n := note(r)
	c, ok := parseJWT([]byte(h.st.JWTSecret), tok)
	if !ok {
		n.Set("token_rejected", clip(tok, 1024))
		return nil
	}
	n.Set("session", c.Jti)
	if !h.st.wasIssued(c.Jti) {
		n.Set("forged_token", clip(tok, 1024))
		n.Event("forged_token")
	}
	return c
}

func (h *Honeypot) requireAuth(f http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.session(r) == nil {
			apiError(w, 401, "unauthorized", "未登录或登录已过期")
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			note(r).Event("session")
		} else {
			note(r).Event("action")
		}
		f(w, r)
	})
}

func (h *Honeypot) initialized(v *visitor) bool {
	if h.cfg.AuthMode != "unclaimed" {
		return true
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.claimed != ""
}

func (h *Honeypot) authStatus(w http.ResponseWriter, r *http.Request) {
	init := h.initialized(h.visitorFor(h.clientIP(r)))
	note(r).Set("initialized", init)
	writeJSON(w, 200, map[string]any{"initialized": init, "setup_required": !init})
}

func (h *Honeypot) authInit(w http.ResponseWriter, r *http.Request) {
	n := note(r)
	var req struct {
		Password string `json:"password"`
	}
	_ = decode(r, &req)
	n.Set("password", req.Password)
	v := h.visitorFor(h.clientIP(r))
	time.Sleep(jitter(70, 140))
	if h.initialized(v) {
		n.Event("init_denied")
		apiError(w, 403, "already_initialized", "系统已完成初始化，请直接登录")
		return
	}
	if len([]rune(req.Password)) < 8 {
		n.Event("init_denied")
		apiError(w, 400, "weak_password", "密码至少需要 8 个字符")
		return
	}
	v.mu.Lock()
	v.claimed = req.Password
	v.mu.Unlock()
	n.Event("init_claim")
	writeJSON(w, 200, map[string]any{"token": h.issue(r), "expires_in": int(tokenTTL.Seconds())})
}

func (h *Honeypot) authLogin(w http.ResponseWriter, r *http.Request) {
	n := note(r)
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		n.Event("login_fail")
		apiError(w, 400, "bad_request", "请求格式错误")
		return
	}
	n.Set("username", req.Username)
	n.Set("password", req.Password)
	time.Sleep(jitter(80, 160))
	v := h.visitorFor(h.clientIP(r))
	if !h.initialized(v) {
		n.Event("login_fail")
		apiError(w, 403, "not_initialized", "系统尚未初始化，请先设置管理员密码")
		return
	}
	ok := false
	for _, p := range h.cfg.Passwords {
		ok = ok || req.Password == p
	}
	v.mu.Lock()
	ok = ok || (v.claimed != "" && req.Password == v.claimed)
	v.mu.Unlock()
	if !ok || !strings.EqualFold(strings.TrimSpace(req.Username), h.cfg.Username) {
		n.Event("login_fail")
		apiError(w, 401, "bad_credentials", "账号或密码不正确")
		return
	}
	n.Event("login_ok")
	writeJSON(w, 200, map[string]any{"token": h.issue(r), "expires_in": int(tokenTTL.Seconds())})
}

func (h *Honeypot) authLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (h *Honeypot) authChange(w http.ResponseWriter, r *http.Request) {
	n := note(r)
	var req struct {
		Old string `json:"old_password"`
		New string `json:"new_password"`
	}
	_ = decode(r, &req)
	n.Set("password", req.Old)
	n.Set("new_password", req.New)
	if len([]rune(req.New)) < 8 {
		apiError(w, 400, "weak_password", "密码至少需要 8 个字符")
		return
	}
	// Remember it for this source IP so a re-login with the new password works.
	v := h.visitorFor(h.clientIP(r))
	v.mu.Lock()
	v.claimed = req.New
	v.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true})
}
