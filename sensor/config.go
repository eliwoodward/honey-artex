package main

// Runtime configuration. Every knob is an HP_* environment variable so the
// honeypot's own settings never show up in the fake ARTEX environment.

import (
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Listen      string
	LogFile     string
	StateDir    string
	LogStdout   bool
	BodyMax     int
	RotateMB    int
	Username    string
	Passwords   []string
	AuthMode    string // "password" or "unclaimed"
	Version     string
	Title       string
	TaskFailSec int
	TrustProxy  bool
	LootFile    string
	IgnoreIPs   map[string]bool
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(env(k, "")); err == nil {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	switch strings.ToLower(env(k, "")) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func loadConfig() *Config {
	c := &Config{
		Listen:      env("HP_LISTEN", ":8787"),
		LogFile:     env("HP_LOG_FILE", "/logs/events.jsonl"),
		StateDir:    env("HP_STATE_DIR", "/logs"),
		LogStdout:   envBool("HP_LOG_STDOUT", true),
		BodyMax:     envInt("HP_LOG_BODY_MAX", 16384),
		RotateMB:    envInt("HP_LOG_ROTATE_MB", 100),
		Username:    env("HP_USERNAME", "ARTEX"),
		Passwords:   splitList(env("HP_PASSWORDS", "artex123456")),
		AuthMode:    strings.ToLower(env("HP_AUTH_MODE", "password")),
		Version:     env("HP_VERSION", "0.3.11"),
		Title:       env("HP_TITLE", "ARTEX | 自主渗透测试平台"),
		TaskFailSec: envInt("HP_TASK_FAIL_SECONDS", 60),
		TrustProxy:  envBool("HP_TRUST_PROXY", false),
		LootFile:    env("HP_LOOT_FILE", ""),
		IgnoreIPs:   map[string]bool{},
	}
	for _, ip := range splitList(env("HP_IGNORE_IPS", "")) {
		c.IgnoreIPs[ip] = true
	}
	if c.AuthMode != "unclaimed" {
		c.AuthMode = "password"
	}
	if c.BodyMax < 0 {
		c.BodyMax = 0
	}
	if c.TaskFailSec < 5 {
		c.TaskFailSec = 5
	}
	return c
}
