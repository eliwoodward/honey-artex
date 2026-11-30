package main

// Per-install state, kept next to the event log so it survives restarts:
// the JWT signing secret (also "leaked" by the fake shell, so forged tokens
// can be told apart from real ones), the fake container hostname and the
// UI build id. Every install generates its own values on first start.

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type State struct {
	JWTSecret string `json:"jwt_secret"`
	HostID    string `json:"host_id"`
	BuildID   string `json:"build_id"`
	Created   string `json:"created_at"`

	dir    string
	mu     sync.Mutex
	issued map[string]bool // jti of every token this install has issued
}

func loadState(dir string) *State {
	s := &State{dir: dir, issued: map[string]bool{}}
	p := filepath.Join(dir, "state.json")
	if b, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(b, s)
	}
	changed := false
	if len(s.JWTSecret) < 32 {
		s.JWTSecret, changed = randHex(32), true
	}
	if len(s.HostID) != 12 {
		s.HostID, changed = randHex(6), true
	}
	if len(s.BuildID) < 8 {
		s.BuildID, changed = randAlnum(21), true
	}
	if s.Created == "" {
		s.Created, changed = time.Now().UTC().Format(time.RFC3339), true
	}
	if changed {
		b, _ := json.MarshalIndent(s, "", "  ")
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err != nil || os.Rename(tmp, p) != nil {
			log.Printf("warning: cannot persist %s (%v); sessions will not survive a restart", p, err)
		}
	}
	if f, err := os.Open(filepath.Join(dir, "issued.txt")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if l := strings.TrimSpace(sc.Text()); l != "" {
				s.issued[l] = true
			}
		}
		f.Close()
	}
	return s
}

func (s *State) recordIssued(jti string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issued[jti] = true
	if f, err := os.OpenFile(filepath.Join(s.dir, "issued.txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.WriteString(jti + "\n")
		f.Close()
	}
}

func (s *State) wasIssued(jti string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issued[jti]
}

// ---------- small random helpers ----------

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"

func randAlnum(n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteByte(alnum[randInt(len(alnum))])
	}
	return sb.String()
}

// randInt returns a uniform int in [0, n).
func randInt(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// jitter returns a duration between lo and hi milliseconds.
func jitter(lo, hi int) time.Duration {
	return time.Duration(lo+randInt(hi-lo+1)) * time.Millisecond
}
