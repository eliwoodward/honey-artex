package main

// Optional, user-supplied "loot": KEY=VALUE pairs planted where intruders
// look (the fake process environment, /opt/artex/.env, the LLM profile key
// hint, the /mcp bearer token). Off unless HP_LOOT_FILE points at a file.
// Put your own canary tokens here; any request that carries one of the
// secret-looking values back is logged as event "loot_hit".

import (
	"bufio"
	"log"
	"os"
	"regexp"
	"strings"
)

type lootItem struct {
	Key   string
	Value string
}

type Loot struct {
	items []lootItem
}

var lootSecretKey = regexp.MustCompile(`(?i)(key|token|secret|passw|pwd)`)

func loadLoot(path string) *Loot {
	l := &Loot{}
	if path == "" {
		return l
	}
	f, err := os.Open(path)
	if err != nil {
		log.Printf("warning: HP_LOOT_FILE %s: %v (loot disabled)", path, err)
		return l
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if k == "" || v == "" {
			continue
		}
		l.items = append(l.items, lootItem{k, v})
		if strings.Contains(v, "REPLACE-ME") {
			log.Printf("note: loot value %s is still a placeholder; replace it with your own canary token", k)
		}
	}
	return l
}

func (l *Loot) enabled() bool { return len(l.items) > 0 }

func (l *Loot) get(key string) string {
	for _, it := range l.items {
		if it.Key == key {
			return it.Value
		}
	}
	return ""
}

// firstSuffix returns the first value whose key ends with suffix.
func (l *Loot) firstSuffix(suffix string) string {
	for _, it := range l.items {
		if strings.HasSuffix(it.Key, suffix) {
			return it.Value
		}
	}
	return ""
}

// match reports which secret-looking loot keys appear in any haystack.
func (l *Loot) match(hay ...string) []string {
	var out []string
	for _, it := range l.items {
		if len(it.Value) < 10 || !lootSecretKey.MatchString(it.Key) {
			continue
		}
		for _, h := range hay {
			if strings.Contains(h, it.Value) {
				out = append(out, it.Key)
				break
			}
		}
	}
	return out
}
