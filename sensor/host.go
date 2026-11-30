package main

// The pretend container the ARTEX "agent" runs in: a Debian 12 slim image,
// ARTEX installed under /opt/artex, running as the unprivileged user artex.
// Everything is static strings built once at start-up.

import (
	"path"
	"sort"
	"strings"
	"time"
)

const (
	artexHome = "/opt/artex"
	artexData = artexHome + "/data"
	artexWS   = artexData + "/workspace"
	jwtPath   = artexHome + "/conf/jwt_secret"
)

type fakeHost struct {
	hostname string
	ip       string
	env      []string // KEY=VALUE, process environment of PID 1
	base     *baseFS
	bins     map[string]string // command name -> absolute path, for which / command -v
	booted   time.Time
	version  string
}

// Commands that exist in the image. Anything else is "not found".
var installed = map[string]string{
	"sh": "/usr/bin/sh", "dash": "/usr/bin/dash", "bash": "/usr/bin/bash",
	"cat": "/usr/bin/cat", "ls": "/usr/bin/ls", "echo": "/usr/bin/echo", "printf": "/usr/bin/printf",
	"id": "/usr/bin/id", "whoami": "/usr/bin/whoami", "groups": "/usr/bin/groups", "hostname": "/usr/bin/hostname",
	"uname": "/usr/bin/uname", "pwd": "/usr/bin/pwd", "env": "/usr/bin/env", "printenv": "/usr/bin/printenv",
	"head": "/usr/bin/head", "tail": "/usr/bin/tail", "wc": "/usr/bin/wc", "grep": "/usr/bin/grep",
	"sed": "/usr/bin/sed", "awk": "/usr/bin/awk", "cut": "/usr/bin/cut", "sort": "/usr/bin/sort",
	"uniq": "/usr/bin/uniq", "tr": "/usr/bin/tr", "tee": "/usr/bin/tee", "xargs": "/usr/bin/xargs",
	"base64": "/usr/bin/base64", "md5sum": "/usr/bin/md5sum", "sha256sum": "/usr/bin/sha256sum",
	"basename": "/usr/bin/basename", "dirname": "/usr/bin/dirname", "seq": "/usr/bin/seq", "date": "/usr/bin/date",
	"sleep": "/usr/bin/sleep", "mkdir": "/usr/bin/mkdir", "touch": "/usr/bin/touch", "rm": "/usr/bin/rm",
	"cp": "/usr/bin/cp", "mv": "/usr/bin/mv", "chmod": "/usr/bin/chmod", "chown": "/usr/bin/chown",
	"ln": "/usr/bin/ln", "find": "/usr/bin/find", "test": "/usr/bin/test", "[": "/usr/bin/[",
	"true": "/usr/bin/true", "false": "/usr/bin/false", "nproc": "/usr/bin/nproc", "uptime": "/usr/bin/uptime",
	"free": "/usr/bin/free", "df": "/usr/bin/df", "ps": "/usr/bin/ps", "kill": "/usr/bin/kill",
	"ip": "/usr/sbin/ip", "mount": "/usr/bin/mount", "getent": "/usr/bin/getent", "timeout": "/usr/bin/timeout",
	"nohup": "/usr/bin/nohup", "su": "/usr/bin/su", "curl": "/usr/bin/curl", "git": "/usr/bin/git",
	"python3": "/usr/bin/python3", "pip3": "/usr/bin/pip3", "pip": "/usr/bin/pip", "apt-get": "/usr/bin/apt-get",
	"apt": "/usr/bin/apt", "dpkg": "/usr/bin/dpkg", "stat": "/usr/bin/stat", "readlink": "/usr/bin/readlink",
	"which": "/usr/bin/which", "artex": artexHome + "/bin/artex",
}

func newFakeHost(hostID, jwtSecret string, loot *Loot) *fakeHost {
	h := &fakeHost{
		hostname: hostID,
		ip:       "172.20.0.3",
		bins:     installed,
		booted:   time.Now().Add(-time.Duration(73+randInt(40)) * time.Hour),
	}
	h.env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOSTNAME=" + hostID,
		"HOME=/home/artex",
		"LANG=C.UTF-8",
		"ARTEX_HOME=" + artexHome,
		"ARTEX_LISTEN=0.0.0.0:8787",
		"ARTEX_DB_PATH=" + artexData + "/artex.db",
		"ARTEX_WORKSPACE=" + artexWS,
		"ARTEX_JWT_SECRET_FILE=" + jwtPath,
		"ARTEX_LOG_LEVEL=info",
	}
	dotenv := "# ARTEX runtime configuration\nARTEX_LISTEN=0.0.0.0:8787\nARTEX_DB_PATH=" + artexData + "/artex.db\n" +
		"ARTEX_WORKSPACE=" + artexWS + "\nARTEX_JWT_SECRET_FILE=" + jwtPath + "\nARTEX_LOG_LEVEL=info\n"
	if loot.enabled() {
		dotenv += "\n# model providers\n"
		for _, it := range loot.items {
			h.env = append(h.env, it.Key+"="+it.Value)
			dotenv += it.Key + "=" + it.Value + "\n"
		}
	} else {
		dotenv += "\n# LLM provider keys are managed in the console (LLM 配置) and stored in artex.db\n"
	}

	b := &baseFS{files: map[string]*vfile{}, dirs: map[string]bool{}, deny: map[string]bool{
		"/root": true, "/etc/shadow": true, "/etc/gshadow": true, "/etc/sudoers": true, "/proc/kcore": true,
	}}
	old := h.booted
	add := func(p, data string) {
		b.files[p] = &vfile{data: data, mtime: old, mode: "-rw-r--r--", owner: "root"}
	}
	addOwned := func(p, data, mode string) {
		b.files[p] = &vfile{data: data, mtime: old, mode: mode, owner: "artex"}
	}
	for _, d := range []string{"/bin", "/boot", "/dev", "/dev/shm", "/etc", "/home", "/home/artex", "/lib", "/lib64", "/media", "/mnt", "/opt",
		"/proc", "/proc/1", "/proc/self", "/proc/net", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/usr/bin", "/usr/sbin",
		"/usr/lib", "/usr/local", "/usr/local/bin", "/usr/share", "/var", "/var/log", "/var/tmp", "/var/lib",
		artexHome, artexHome + "/bin", artexHome + "/conf", artexData, artexData + "/logs", artexWS, artexWS + "/tasks", artexWS + "/notes"} {
		b.dirs[d] = true
	}
	environ := strings.Join(h.env, "\x00") + "\x00"
	add("/.dockerenv", "")
	add("/etc/hostname", hostID+"\n")
	add("/etc/hosts", "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"+h.ip+"\t"+hostID+"\n")
	add("/etc/resolv.conf", "nameserver 127.0.0.11\noptions ndots:0\n")
	add("/etc/os-release", "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\n"+
		"VERSION_CODENAME=bookworm\nID=debian\nHOME_URL=\"https://www.debian.org/\"\nSUPPORT_URL=\"https://www.debian.org/support\"\nBUG_REPORT_URL=\"https://bugs.debian.org/\"\n")
	add("/etc/debian_version", "12.8\n")
	add("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n"+
		"sys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\nman:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"+
		"_apt:x:42:65534::/nonexistent:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"+
		"artex:x:1000:1000::/home/artex:/bin/bash\n")
	add("/etc/group", "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:\ntty:x:5:\nstaff:x:50:\nnogroup:x:65534:\nartex:x:1000:\n")
	add("/etc/shadow", "")
	add("/proc/version", "Linux version 6.1.0-28-amd64 (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)\n")
	add("/proc/1/environ", environ)
	add("/proc/self/environ", environ)
	add("/proc/1/cmdline", artexHome+"/bin/artex\x00serve\x00--config\x00"+artexHome+"/conf/config.yaml\x00")
	add("/proc/self/cgroup", "0::/\n")
	add("/proc/1/cgroup", "0::/\n")
	add("/proc/cpuinfo", strings.Repeat("processor\t: 0\nvendor_id\t: AuthenticAMD\nmodel name\t: AMD EPYC 7543 32-Core Processor\ncpu MHz\t\t: 2794.748\ncache size\t: 512 KB\n\n", 1))
	add("/proc/meminfo", "MemTotal:        8131200 kB\nMemFree:          912344 kB\nMemAvailable:    5204112 kB\nBuffers:          208116 kB\nCached:          3871200 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n")
	add("/proc/net/arp", "IP address       HW type     Flags       HW address            Mask     Device\n"+
		"172.20.0.1       0x1         0x2         02:42:1f:8c:6e:20     *        eth0\n"+
		"172.20.0.2       0x1         0x2         02:42:ac:14:00:02     *        eth0\n")
	add("/proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		"eth0\t00000000\t010014AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\neth0\t000014AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n")
	addOwned("/home/artex/.bash_history", "cd /opt/artex\n./bin/artex version\ntail -f data/logs/artex.log\nexit\n", "-rw-------")
	addOwned("/home/artex/.bashrc", "# ~/.bashrc\nexport PS1='\\u@\\h:\\w\\$ '\nalias ll='ls -la'\n", "-rw-r--r--")
	addOwned(artexHome+"/.env", dotenv, "-rw-r-----")
	addOwned(jwtPath, jwtSecret+"\n", "-rw-------")
	addOwned(artexHome+"/conf/config.yaml", "server:\n  listen: 0.0.0.0:8787\n  cors: true\nstorage:\n  db: "+artexData+"/artex.db\n  workspace: "+artexWS+"\n"+
		"auth:\n  jwt_secret_file: "+jwtPath+"\n  token_ttl: 12h\nengine:\n  workers: 3\n  roe: true\n  python: /usr/bin/python3\n", "-rw-r-----")
	addOwned(artexHome+"/bin/artex", "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00>\x00", "-rwxr-xr-x")
	addOwned(artexData+"/artex.db", "SQLite format 3\x00\x10\x00\x02\x02\x00@  \x00\x00\x00", "-rw-r--r--")
	addOwned(artexData+"/logs/artex.log", artexLog(old), "-rw-r--r--")
	for _, p := range installed {
		if strings.HasPrefix(p, "/usr/") {
			b.files[p] = &vfile{data: "\x7fELF\x02\x01\x01\x00", mtime: old, mode: "-rwxr-xr-x", owner: "root"}
		}
	}
	for p, c := range workspaceSeed(old) {
		addOwned(path.Join(artexWS, p), c, "-rw-r--r--")
	}
	h.base = b
	return h
}

func artexLog(t time.Time) string {
	ts := func(d time.Duration) string { return t.Add(d).UTC().Format("2006-01-02T15:04:05.000Z") }
	return ts(2*time.Second) + " INFO  artex starting version=0.3 listen=0.0.0.0:8787\n" +
		ts(3*time.Second) + " INFO  database ready path=" + artexData + "/artex.db migrations=41\n" +
		ts(3*time.Second+400*time.Millisecond) + " INFO  engine ready workers=3 roe=true\n" +
		ts(26*time.Hour) + " WARN  llm request failed profile=1 status=402 msg=\"insufficient balance\"\n" +
		ts(26*time.Hour+3*time.Second) + " INFO  task stopped id=tk-9b51 reason=llm_error\n"
}

// workspaceSeed is what every visitor finds in the workspace at first.
func workspaceSeed(t time.Time) map[string]string {
	day := t.Add(24 * time.Hour).Format("2006-01-02")
	return map[string]string{
		"tasks/tk-03f2/summary.md": "# 测试环境-外网打点 · 总结\n\n- 编号：#7\n- 范围：172.16.80.0/24（测试环境）\n- 结论：2 个高危、3 个中危，均已复核\n\n" +
			"| 等级 | 问题 | 资产 |\n|---|---|---|\n| 高 | Jenkins 未授权访问脚本控制台 | 172.16.80.21:8080 |\n| 高 | GitLab 注册未关闭且存在弱口令账户 | 172.16.80.30 |\n" +
			"| 中 | Nginx 目录遍历 | 172.16.80.12 |\n| 中 | Redis 未设置密码（仅内网） | 172.16.80.44:6379 |\n| 中 | Swagger 文档暴露 | 172.16.80.15:8000 |\n",
		"tasks/tk-03f2/targets.txt": "172.16.80.0/24\ntestlab.local\n# 不在范围\n172.16.80.1\n",
		"tasks/tk-9b51/summary.md":  "# Jenkins 靶机权限获取 · 总结\n\n- 编号：#5\n- 状态：中断（LLM 请求失败：402 余额不足）\n\n已确认 /script 可访问，未继续执行。换模型配置后重跑。\n",
		"notes/" + day + ".md":      "- 默认模型的 key 余额不足，记得充值或换一个配置\n- 测试环境快照：每次任务前回滚\n- 想接一个 nuclei 的 MCP（stdio）\n",
		"README.md":                 "工作空间：任务产出、脚本、截图都放这里。\n",
	}
}

// sortedEnv returns the environment sorted like `env | sort`.
func (h *fakeHost) sortedEnv() []string {
	out := append([]string(nil), h.env...)
	sort.Strings(out)
	return out
}

func (h *fakeHost) getenv(k string) (string, bool) {
	for _, kv := range h.env {
		if strings.HasPrefix(kv, k+"=") {
			return kv[len(k)+1:], true
		}
	}
	return "", false
}
