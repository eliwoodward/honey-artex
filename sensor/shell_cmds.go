package main

// The emulated commands. Each one computes its output from strings: the fake
// host, the visitor's overlay filesystem and its arguments. None of them
// starts a process, opens a socket or reads the real disk.

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type cmdFn func(sh *shell, a []string, io ioctx) int

var commands map[string]cmdFn

// Shell builtins exist even though there is no binary for them.
var shellBuiltins = map[string]bool{
	":": true, "true": true, "false": true, "exit": true, "return": true, "echo": true, "printf": true, "cd": true, "pwd": true,
	"export": true, "readonly": true, "local": true, "unset": true, "set": true, "trap": true, "umask": true, "wait": true,
	"alias": true, "unalias": true, "hash": true, "ulimit": true, "shift": true, "jobs": true, "read": true, "eval": true,
	".": true, "source": true, "exec": true, "type": true, "command": true, "test": true, "[": true, "kill": true,
}

func init() {
	commands = map[string]cmdFn{
		":": cTrue, "true": cTrue, "false": cFalse, "exit": cExit, "return": cExit,
		"set": cTrue, "trap": cTrue, "umask": cTrue, "wait": cTrue, "alias": cTrue, "unalias": cTrue, "hash": cTrue,
		"shift": cTrue, "jobs": cTrue, "ulimit": cUlimit, "kill": cTrue, "sleep": cSleep,
		"echo": cEcho, "printf": cPrintf, "cd": cCd, "pwd": cPwd,
		"export": cExport, "readonly": cExport, "local": cExport, "unset": cUnset, "read": cRead,
		"eval": cEval, ".": cSource, "source": cSource, "exec": cExec, "type": cType, "command": cCommand, "which": cWhich,
		"test": cTest, "[": cTest,
		"id": cID, "whoami": cWhoami, "groups": cGroups, "hostname": cHostname, "uname": cUname,
		"env": cEnv, "printenv": cPrintenv,
		"cat": cCat, "head": cHead, "tail": cTail, "wc": cWc, "grep": cGrep, "sed": cSed, "awk": cAwk,
		"cut": cCut, "sort": cSort, "uniq": cUniq, "tr": cTr, "tee": cTee, "xargs": cXargs,
		"base64": cBase64, "md5sum": cHash, "sha256sum": cHash, "basename": cBasename, "dirname": cDirname,
		"seq": cSeq, "date": cDate, "mkdir": cMkdir, "touch": cTouch, "rm": cRm, "cp": cCp, "mv": cCp,
		"chmod": cChmod, "chown": cChown, "ln": cTrue, "find": cFind, "ls": cLs, "stat": cStat, "readlink": cReadlink,
		"nproc": cNproc, "uptime": cUptime, "free": cFree, "df": cDf, "ps": cPs, "ip": cIP, "mount": cMount,
		"getent": cGetent, "timeout": cTimeout, "nohup": cNohup, "su": cSu,
		"curl": cCurl, "git": cGit, "python3": cPython, "pip": cPip, "pip3": cPip,
		"apt-get": cApt, "apt": cApt, "dpkg": cDpkg, "sh": cSh, "dash": cSh, "bash": cSh, "artex": cArtex,
	}
}

func cTrue(sh *shell, a []string, io ioctx) int  { return 0 }
func cFalse(sh *shell, a []string, io ioctx) int { return 1 }

func cExit(sh *shell, a []string, io ioctx) int {
	st := sh.status
	if len(a) > 1 {
		st, _ = strconv.Atoi(a[1])
	}
	sh.exited = true
	sh.status = st & 255
	return sh.status
}

func cUlimit(sh *shell, a []string, io ioctx) int {
	io.out.WriteString("unlimited\n")
	return 0
}

func cSleep(sh *shell, a []string, io ioctx) int {
	for _, x := range a[1:] {
		if f, err := strconv.ParseFloat(strings.TrimRight(x, "smhd"), 64); err == nil && f > 0 {
			sh.slept += int(f * 1000)
		}
	}
	return 0
}

// ---------- output ----------

// cEscapes interprets echo/printf backslash escapes; stop is set by \c.
func cEscapes(s string) (string, bool) {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			out.WriteByte('\n')
		case 't':
			out.WriteByte('\t')
		case 'r':
			out.WriteByte('\r')
		case 'a':
			out.WriteByte(7)
		case 'b':
			out.WriteByte(8)
		case 'f':
			out.WriteByte(12)
		case 'v':
			out.WriteByte(11)
		case 'e':
			out.WriteByte(27)
		case '\\':
			out.WriteByte('\\')
		case 'c':
			return out.String(), true
		case '0':
			j := i + 1
			for j < len(s) && j < i+4 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			n, _ := strconv.ParseUint("0"+s[i+1:j], 8, 8)
			out.WriteByte(byte(n))
			i = j - 1
		default:
			out.WriteByte('\\')
			out.WriteByte(s[i])
		}
	}
	return out.String(), false
}

func cEcho(sh *shell, a []string, io ioctx) int {
	args := a[1:]
	nl, esc := true, !sh.bash // dash's echo always interprets escapes
flags:
	for len(args) > 0 {
		f := args[0]
		switch {
		case f == "-n":
			nl = false
		case sh.bash && f == "-e":
			esc = true
		case sh.bash && f == "-E":
			esc = false
		case sh.bash && (f == "-ne" || f == "-en"):
			nl, esc = false, true
		default:
			break flags
		}
		args = args[1:]
	}
	s := strings.Join(args, " ")
	if esc {
		var stop bool
		if s, stop = cEscapes(s); stop {
			nl = false
		}
	}
	io.out.WriteString(s)
	if nl {
		io.out.WriteString("\n")
	}
	return 0
}

var printfVerb = regexp.MustCompile(`%([-+ #0]*)(\d*)(?:\.(\d+))?([sbdiuxXoc%])`)

func cPrintf(sh *shell, a []string, io ioctx) int {
	if len(a) < 2 {
		io.err.WriteString(sh.prefix() + "printf: usage: printf format [arguments]\n")
		return 2
	}
	format, args := a[1], a[2:]
	for round := 0; round < 100; round++ {
		used := 0
		out := printfVerb.ReplaceAllStringFunc(format, func(m string) string {
			p := printfVerb.FindStringSubmatch(m)
			flags, width, prec, verb := p[1], p[2], p[3], p[4]
			if verb == "%" {
				return "%"
			}
			arg := ""
			if used < len(args) {
				arg = args[used]
			}
			used++
			if w, _ := strconv.Atoi(width); w > 200 {
				width = "200"
			}
			spec := "%" + flags + width
			if prec != "" {
				spec += "." + prec
			}
			switch verb {
			case "s":
				return fmt.Sprintf(spec+"s", arg)
			case "b":
				s, _ := cEscapes(arg)
				return fmt.Sprintf(spec+"s", s)
			case "c":
				if arg == "" {
					return ""
				}
				return arg[:1]
			default:
				n, _ := strconv.ParseInt(strings.TrimSpace(arg), 0, 64)
				v := verb
				if v == "i" || v == "u" {
					v = "d"
				}
				return fmt.Sprintf(spec+v, n)
			}
		})
		out, _ = cEscapes(out)
		io.out.WriteString(out)
		if used == 0 || len(args) <= used {
			break
		}
		args = args[used:]
	}
	return 0
}

// ---------- shell state ----------

func cCd(sh *shell, a []string, io ioctx) int {
	dir := "/home/artex"
	if len(a) > 1 && a[1] != "-" {
		dir = a[1]
	}
	p := cleanPath(sh.cwd, dir)
	if sh.fs.denied(p) || !sh.fs.isDir(p) {
		reason := "No such file or directory"
		if sh.fs.denied(p) {
			reason = "Permission denied"
		} else if _, ok := sh.fs.stat(p); ok {
			reason = "Not a directory"
		}
		if sh.bash {
			io.err.WriteString("bash: line 1: cd: " + dir + ": " + reason + "\n")
			return 1
		}
		io.err.WriteString("sh: 1: cd: can't cd to " + dir + "\n")
		return 2
	}
	sh.cwd = p
	sh.vars["PWD"] = p
	return 0
}

func cPwd(sh *shell, a []string, io ioctx) int {
	io.out.WriteString(sh.cwd + "\n")
	return 0
}

func cExport(sh *shell, a []string, io ioctx) int {
	for _, x := range a[1:] {
		if k, v, ok := strings.Cut(x, "="); ok && isAssignment(x) {
			sh.setVar(k, v)
		}
	}
	return 0
}

func cUnset(sh *shell, a []string, io ioctx) int {
	for _, x := range a[1:] {
		delete(sh.vars, x)
	}
	return 0
}

func cRead(sh *shell, a []string, io ioctx) int {
	var names []string
	for i := 1; i < len(a); i++ {
		switch {
		case a[i] == "-p" || a[i] == "-t" || a[i] == "-n" || a[i] == "-d" || a[i] == "-u":
			i++
		case strings.HasPrefix(a[i], "-"):
		default:
			names = append(names, a[i])
		}
	}
	if len(names) == 0 {
		names = []string{"REPLY"}
	}
	line, ok := io.in.line()
	f := strings.Fields(line)
	for i, n := range names {
		switch {
		case i == len(names)-1 && i < len(f):
			sh.setVar(n, strings.Join(f[i:], " "))
		case i < len(f):
			sh.setVar(n, f[i])
		default:
			sh.setVar(n, "")
		}
	}
	if !ok {
		return 1
	}
	return 0
}

// cEval re-parses its arguments with this same emulator; nothing is evaluated for real.
func cEval(sh *shell, a []string, io ioctx) int {
	if sh.depth >= maxCallDep {
		return 1
	}
	sh.depth++
	sh.runScript(strings.Join(a[1:], " "), io)
	sh.depth--
	return sh.status
}

func cSource(sh *shell, a []string, io ioctx) int {
	if len(a) < 2 {
		return 0
	}
	data, err := sh.fs.read(cleanPath(sh.cwd, a[1]))
	if err != nil {
		io.err.WriteString(sh.prefix() + a[0] + ": cannot open " + a[1] + ": No such file\n")
		return 2
	}
	if sh.depth >= maxCallDep {
		return 1
	}
	sh.depth++
	sh.runScript(data, io)
	sh.depth--
	return sh.status
}

func cExec(sh *shell, a []string, io ioctx) int {
	if len(a) < 2 {
		return 0
	}
	st := sh.dispatch(a[1:], io)
	sh.exited = true
	return st
}

func (sh *shell) lookup(name string) (string, bool) {
	if _, ok := sh.funcs[name]; ok {
		return name, true
	}
	if shellBuiltins[name] {
		return name, true
	}
	p, ok := sh.h.bins[name]
	return p, ok
}

func cCommand(sh *shell, a []string, io ioctx) int {
	if len(a) > 2 && (a[1] == "-v" || a[1] == "-V") {
		st := 0
		for _, n := range a[2:] {
			if p, ok := sh.lookup(n); ok {
				io.out.WriteString(p + "\n")
			} else {
				st = 1
			}
		}
		return st
	}
	if len(a) > 1 {
		return sh.dispatch(a[1:], io)
	}
	return 0
}

func cType(sh *shell, a []string, io ioctx) int {
	st := 0
	for _, n := range a[1:] {
		switch p, ok := sh.lookup(n); {
		case !ok:
			io.out.WriteString(n + ": not found\n")
			st = 127
		case shellBuiltins[n]:
			io.out.WriteString(n + " is a shell builtin\n")
		default:
			io.out.WriteString(n + " is " + p + "\n")
		}
	}
	return st
}

func cWhich(sh *shell, a []string, io ioctx) int {
	st := 0
	for _, n := range a[1:] {
		if strings.HasPrefix(n, "-") {
			continue
		}
		if p, ok := sh.h.bins[n]; ok {
			io.out.WriteString(p + "\n")
		} else {
			st = 1
		}
	}
	return st
}

func cTest(sh *shell, a []string, io ioctx) int {
	args := a[1:]
	if a[0] == "[" {
		if len(args) == 0 || args[len(args)-1] != "]" {
			io.err.WriteString(sh.prefix() + "[: missing ]\n")
			return 2
		}
		args = args[:len(args)-1]
	}
	if sh.testExpr(args) {
		return 0
	}
	return 1
}

func (sh *shell) testExpr(a []string) bool {
	for i, x := range a { // -o and -a, lowest precedence first
		if x == "-o" {
			return sh.testExpr(a[:i]) || sh.testExpr(a[i+1:])
		}
	}
	for i, x := range a {
		if x == "-a" && i > 0 {
			return sh.testExpr(a[:i]) && sh.testExpr(a[i+1:])
		}
	}
	if len(a) > 0 && a[0] == "!" {
		return !sh.testExpr(a[1:])
	}
	switch len(a) {
	case 0:
		return false
	case 1:
		return a[0] != ""
	case 2:
		p := cleanPath(sh.cwd, a[1])
		f, isFile := sh.fs.stat(p)
		switch a[0] {
		case "-n":
			return a[1] != ""
		case "-z":
			return a[1] == ""
		case "-e":
			return sh.fs.exists(p)
		case "-f":
			return isFile
		case "-d":
			return sh.fs.isDir(p)
		case "-s":
			return isFile && f.data != ""
		case "-r":
			return sh.fs.exists(p) && !sh.fs.denied(p) && (!isFile || f.mode[1] == 'r' || f.owner == "artex" || f.mode[7] == 'r')
		case "-w":
			return sh.fs.exists(p) && writable(p)
		case "-x":
			return isFile && strings.Contains(f.mode, "x") || sh.fs.isDir(p)
		case "-L", "-h", "-S", "-p", "-b", "-c":
			return false
		}
	case 3:
		l, op, r := a[0], a[1], a[2]
		li, e1 := strconv.Atoi(l)
		ri, e2 := strconv.Atoi(r)
		num := e1 == nil && e2 == nil
		switch op {
		case "=", "==":
			return l == r
		case "!=":
			return l != r
		case "-eq":
			return num && li == ri
		case "-ne":
			return num && li != ri
		case "-lt":
			return num && li < ri
		case "-le":
			return num && li <= ri
		case "-gt":
			return num && li > ri
		case "-ge":
			return num && li >= ri
		}
	}
	return false
}

// ---------- identity ----------

func cID(sh *shell, a []string, io ioctx) int {
	user := "artex"
	flags := ""
	for _, x := range a[1:] {
		if strings.HasPrefix(x, "-") {
			flags += x[1:]
		} else {
			user = x
		}
	}
	uid := map[string]string{"artex": "1000", "root": "0", "nobody": "65534", "daemon": "1"}[user]
	if uid == "" {
		io.err.WriteString("id: '" + user + "': no such user\n")
		return 1
	}
	switch {
	case strings.Contains(flags, "u") && strings.Contains(flags, "n"), strings.Contains(flags, "g") && strings.Contains(flags, "n"):
		io.out.WriteString(user + "\n")
	case strings.Contains(flags, "u"), strings.Contains(flags, "g"):
		io.out.WriteString(uid + "\n")
	case strings.Contains(flags, "G"):
		io.out.WriteString(uid + "\n")
	default:
		io.out.WriteString(fmt.Sprintf("uid=%s(%s) gid=%s(%s) groups=%s(%s)\n", uid, user, uid, user, uid, user))
	}
	return 0
}

func cWhoami(sh *shell, a []string, io ioctx) int {
	io.out.WriteString("artex\n")
	return 0
}

func cGroups(sh *shell, a []string, io ioctx) int {
	io.out.WriteString("artex\n")
	return 0
}

func cHostname(sh *shell, a []string, io ioctx) int {
	if len(a) > 1 && (a[1] == "-i" || a[1] == "-I") {
		io.out.WriteString(sh.h.ip + "\n")
	} else if len(a) > 1 && !strings.HasPrefix(a[1], "-") {
		io.err.WriteString("hostname: you must be root to change the host name\n")
		return 1
	} else {
		io.out.WriteString(sh.h.hostname + "\n")
	}
	return 0
}

func cUname(sh *shell, a []string, io ioctx) int {
	parts := map[byte]string{'s': "Linux", 'n': sh.h.hostname, 'r': "6.1.0-28-amd64",
		'v': "#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)", 'm': "x86_64", 'o': "GNU/Linux"}
	flags := ""
	for _, x := range a[1:] {
		switch x {
		case "--all":
			flags += "a"
		case "--kernel-release":
			flags += "r"
		case "--machine":
			flags += "m"
		default:
			flags += strings.TrimLeft(x, "-")
		}
	}
	if flags == "" {
		flags = "s"
	}
	if strings.Contains(flags, "a") {
		flags = "snrvmo"
	}
	var out []string
	for _, k := range []byte("snrvmo") {
		if strings.IndexByte(flags, k) >= 0 {
			out = append(out, parts[k])
		}
	}
	if strings.ContainsAny(flags, "pi") && !strings.Contains(flags, "a") {
		out = append(out, "unknown")
	}
	io.out.WriteString(strings.Join(out, " ") + "\n")
	return 0
}

func cEnv(sh *shell, a []string, io ioctx) int {
	args := a[1:]
	for len(args) > 0 && (strings.HasPrefix(args[0], "-") || isAssignment(args[0])) {
		if k, v, ok := strings.Cut(args[0], "="); ok && isAssignment(args[0]) {
			sh.setVar(k, v)
		}
		args = args[1:]
	}
	if len(args) > 0 {
		return sh.dispatch(args, io)
	}
	for _, kv := range sh.h.env {
		io.out.WriteString(kv + "\n")
	}
	return 0
}

func cPrintenv(sh *shell, a []string, io ioctx) int {
	if len(a) == 1 {
		return cEnv(sh, a[:1], io)
	}
	st := 0
	for _, k := range a[1:] {
		if v, ok := sh.h.getenv(k); ok {
			io.out.WriteString(v + "\n")
		} else {
			st = 1
		}
	}
	return st
}

// ---------- files and text ----------

func fileErr(tool, name string, err error) string {
	return tool + ": " + name + ": " + err.Error() + "\n"
}

// inputs returns the contents of the named files (or stdin), reporting errors.
func (sh *shell) inputs(tool string, files []string, io ioctx) ([]string, []string, int) {
	if len(files) == 0 {
		return []string{io.in.all()}, []string{"-"}, 0
	}
	var datas, names []string
	st := 0
	for _, f := range files {
		if f == "-" {
			datas, names = append(datas, io.in.all()), append(names, "-")
			continue
		}
		d, err := sh.fs.read(cleanPath(sh.cwd, f))
		if err != nil {
			io.err.WriteString(fileErr(tool, f, err))
			st = 1
			continue
		}
		datas, names = append(datas, d), append(names, f)
	}
	return datas, names, st
}

func splitFlags(a []string, withValue string) (map[string]string, []string) {
	fl := map[string]string{}
	var rest []string
	for i := 0; i < len(a); i++ {
		x := a[i]
		if x == "--" {
			rest = append(rest, a[i+1:]...)
			break
		}
		if len(x) > 1 && x[0] == '-' {
			if strings.HasPrefix(x, "--") {
				k, v, _ := strings.Cut(x[2:], "=")
				fl[k] = v
				continue
			}
			for j := 1; j < len(x); j++ {
				c := string(x[j])
				if strings.Contains(withValue, c) {
					if j+1 < len(x) {
						fl[c] = x[j+1:]
					} else if i+1 < len(a) {
						i++
						fl[c] = a[i]
					}
					break
				}
				fl[c] = ""
			}
			continue
		}
		rest = append(rest, x)
	}
	return fl, rest
}

func has(fl map[string]string, keys ...string) bool {
	for _, k := range keys {
		if _, ok := fl[k]; ok {
			return true
		}
	}
	return false
}

func cCat(sh *shell, a []string, io ioctx) int {
	_, files := splitFlags(a[1:], "")
	datas, _, st := sh.inputs("cat", files, io)
	for _, d := range datas {
		io.out.WriteString(d)
	}
	return st
}

func lines(s string) []string {
	if s == "" {
		return nil
	}
	l := strings.SplitAfter(s, "\n")
	if l[len(l)-1] == "" {
		l = l[:len(l)-1]
	}
	return l
}

func headTail(sh *shell, a []string, io ioctx, head bool) int {
	n, bytesMode, fromStart := 10, false, false
	var files []string
	for i := 1; i < len(a); i++ {
		x := a[i]
		switch {
		case (x == "-n" || x == "-c") && i+1 < len(a):
			bytesMode = x == "-c"
			i++
			v := a[i]
			if strings.HasPrefix(v, "+") {
				fromStart = true
			}
			n, _ = strconv.Atoi(strings.TrimLeft(v, "+-"))
		case strings.HasPrefix(x, "-n") && len(x) > 2:
			n, _ = strconv.Atoi(strings.TrimLeft(x[2:], "+-"))
		case x == "-f" || x == "-F" || x == "-q":
		case strings.HasPrefix(x, "-") && len(x) > 1:
			if v, err := strconv.Atoi(x[1:]); err == nil {
				n = v
			}
		default:
			files = append(files, x)
		}
	}
	tool := map[bool]string{true: "head", false: "tail"}[head]
	datas, names, st := sh.inputs(tool, files, io)
	for i, d := range datas {
		if len(datas) > 1 {
			if i > 0 {
				io.out.WriteString("\n")
			}
			io.out.WriteString("==> " + names[i] + " <==\n")
		}
		if bytesMode {
			switch {
			case head:
				d = d[:min(n, len(d))]
			case fromStart:
				d = d[min(max(n-1, 0), len(d)):]
			default:
				d = d[max(len(d)-n, 0):]
			}
			io.out.WriteString(d)
			continue
		}
		l := lines(d)
		switch {
		case head:
			l = l[:min(n, len(l))]
		case fromStart:
			l = l[min(max(n-1, 0), len(l)):]
		default:
			l = l[max(len(l)-n, 0):]
		}
		io.out.WriteString(strings.Join(l, ""))
	}
	return st
}

func cHead(sh *shell, a []string, io ioctx) int { return headTail(sh, a, io, true) }
func cTail(sh *shell, a []string, io ioctx) int { return headTail(sh, a, io, false) }

func cWc(sh *shell, a []string, io ioctx) int {
	fl, files := splitFlags(a[1:], "")
	datas, names, st := sh.inputs("wc", files, io)
	for i, d := range datas {
		var cols []string
		all := !has(fl, "l", "w", "c", "m", "lines", "words", "bytes")
		if all || has(fl, "l", "lines") {
			cols = append(cols, strconv.Itoa(strings.Count(d, "\n")))
		}
		if all || has(fl, "w", "words") {
			cols = append(cols, strconv.Itoa(len(strings.Fields(d))))
		}
		if all || has(fl, "c", "m", "bytes") {
			cols = append(cols, strconv.Itoa(len(d)))
		}
		line := strings.Join(cols, " ")
		if all && names[i] == "-" {
			line = ""
			for _, c := range cols {
				line += fmt.Sprintf("%7s ", c)
			}
			line = strings.TrimRight(line, " ")
		}
		if names[i] != "-" {
			line += " " + names[i]
		}
		io.out.WriteString(line + "\n")
	}
	return st
}

// breToRE2 converts a POSIX basic regular expression to Go syntax.
func breToRE2(p string) string {
	var out strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '\\' && i+1 < len(p) {
			n := p[i+1]
			if strings.IndexByte("|(){}+?", n) >= 0 {
				out.WriteByte(n)
				i++
				continue
			}
			out.WriteByte(c)
			out.WriteByte(n)
			i++
			continue
		}
		if strings.IndexByte("|(){}+?", c) >= 0 {
			out.WriteByte('\\')
		}
		out.WriteByte(c)
	}
	return out.String()
}

func compilePattern(pats []string, ere, fixed, icase, word bool) (*regexp.Regexp, error) {
	var alts []string
	for _, p := range pats {
		switch {
		case fixed:
			p = regexp.QuoteMeta(p)
		case !ere:
			p = breToRE2(p)
		}
		alts = append(alts, "(?:"+p+")")
	}
	expr := strings.Join(alts, "|")
	if word {
		expr = `\b(?:` + expr + `)\b`
	}
	if icase {
		expr = "(?i)" + expr
	}
	return regexp.Compile(expr)
}

func cGrep(sh *shell, a []string, io ioctx) int {
	fl, rest := splitFlags(a[1:], "eABCmf")
	var pats []string
	if e, ok := fl["e"]; ok {
		pats = append(pats, e)
	} else if len(rest) > 0 {
		pats, rest = append(pats, rest[0]), rest[1:]
	}
	if len(pats) == 0 {
		io.err.WriteString("Usage: grep [OPTION]... PATTERNS [FILE]...\n")
		return 2
	}
	ere := a[0] == "egrep" || has(fl, "E", "extended-regexp")
	rx, err := compilePattern(pats, ere, has(fl, "F", "fixed-strings"), has(fl, "i", "ignore-case"), has(fl, "w"))
	if err != nil {
		io.err.WriteString("grep: Unmatched ( or \\(\n")
		return 2
	}
	recursive := has(fl, "r", "R", "recursive")
	if recursive && len(rest) == 0 {
		rest = []string{"."}
	}
	type src struct{ name, data string }
	var srcs []src
	st := 1
	errSeen := false
	if len(rest) == 0 {
		srcs = append(srcs, src{"(standard input)", io.in.all()})
	}
	for _, f := range rest {
		p := cleanPath(sh.cwd, f)
		if sh.fs.isDir(p) && !sh.fs.denied(p) {
			if !recursive {
				if !has(fl, "s") {
					io.err.WriteString("grep: " + f + ": Is a directory\n")
				}
				errSeen = true
				continue
			}
			sh.fs.walk(p, -1, func(q string, dir bool, _ int) {
				if dir || len(srcs) > 2000 {
					return
				}
				d, err := sh.fs.read(q)
				if err != nil {
					if !has(fl, "s") {
						io.err.WriteString("grep: " + q + ": " + err.Error() + "\n")
					}
					return
				}
				name := q
				if !strings.HasPrefix(f, "/") {
					name = path.Join(f, strings.TrimPrefix(q, p+"/"))
				}
				srcs = append(srcs, src{name, d})
			})
			continue
		}
		d, err := sh.fs.read(p)
		if err != nil {
			if !has(fl, "s", "no-messages") {
				io.err.WriteString("grep: " + f + ": " + err.Error() + "\n")
			}
			errSeen = true
			continue
		}
		srcs = append(srcs, src{f, d})
	}
	showName := (len(srcs) > 1 || recursive) && !has(fl, "h") || has(fl, "H")
	invert := has(fl, "v", "invert-match")
	for _, s := range srcs {
		count := 0
		for i, l := range strings.Split(strings.TrimSuffix(s.data, "\n"), "\n") {
			if s.data == "" {
				break
			}
			if rx.MatchString(l) == invert {
				continue
			}
			count++
			st = 0
			if has(fl, "q", "quiet", "l", "c", "count", "files-with-matches") {
				continue
			}
			pre := ""
			if showName {
				pre = s.name + ":"
			}
			if has(fl, "n", "line-number") {
				pre += strconv.Itoa(i+1) + ":"
			}
			if has(fl, "o") && !invert {
				for _, m := range rx.FindAllString(l, 20) {
					io.out.WriteString(pre + m + "\n")
				}
				continue
			}
			io.out.WriteString(pre + l + "\n")
		}
		if has(fl, "q", "quiet") && st == 0 {
			return 0
		}
		if has(fl, "c", "count") {
			if showName {
				io.out.WriteString(s.name + ":")
			}
			io.out.WriteString(strconv.Itoa(count) + "\n")
		} else if has(fl, "l", "files-with-matches") && count > 0 {
			io.out.WriteString(s.name + "\n")
		}
	}
	if errSeen && st != 0 {
		return 2
	}
	return st
}

// cSed supports the common one-liners: s///, p, d with line, $ and /re/ addresses.
func cSed(sh *shell, a []string, io ioctx) int {
	fl, rest := splitFlags(a[1:], "ef")
	var script string
	if e, ok := fl["e"]; ok {
		script = e
	} else if len(rest) > 0 {
		script, rest = rest[0], rest[1:]
	}
	ere := has(fl, "E", "r")
	quiet := has(fl, "n", "quiet")
	inPlace := has(fl, "i")
	type sedCmd struct {
		a1, a2 string
		op     byte
		re     *regexp.Regexp
		repl   string
		global bool
		print  bool
	}
	var cmds []sedCmd
	addrRe := regexp.MustCompile(`^(\d+|\$|/(?:[^/\\]|\\.)*/)?(?:,(\d+|\$|/(?:[^/\\]|\\.)*/))?\s*(.*)$`)
	for _, part := range strings.Split(script, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		m := addrRe.FindStringSubmatch(part)
		c := sedCmd{a1: m[1], a2: m[2]}
		body := m[3]
		if body == "" {
			continue
		}
		c.op = body[0]
		if c.op == 's' && len(body) > 1 {
			d := string(body[1])
			fields := strings.Split(body[2:], d)
			if len(fields) < 2 {
				io.err.WriteString("sed: -e expression #1, char " + strconv.Itoa(len(body)) + ": unterminated `s' command\n")
				return 1
			}
			pat := fields[0]
			if !ere {
				pat = breToRE2(pat)
			}
			flags := ""
			if len(fields) > 2 {
				flags = fields[2]
			}
			if strings.Contains(flags, "I") || strings.Contains(flags, "i") {
				pat = "(?i)" + pat
			}
			rx, err := regexp.Compile(pat)
			if err != nil {
				io.err.WriteString("sed: -e expression #1, char " + strconv.Itoa(len(body)) + ": Invalid preceding regular expression\n")
				return 1
			}
			repl := strings.ReplaceAll(fields[1], "$", "$$")
			repl = regexp.MustCompile(`\\(\d)`).ReplaceAllString(repl, "$${$1}")
			repl = strings.ReplaceAll(repl, "&", "${0}")
			c.re, c.repl, c.global, c.print = rx, repl, strings.Contains(flags, "g"), strings.Contains(flags, "p")
		}
		cmds = append(cmds, c)
	}
	matchAddr := func(addr string, n int, last bool, line string) bool {
		switch {
		case addr == "$":
			return last
		case strings.HasPrefix(addr, "/"):
			p := addr[1 : len(addr)-1]
			if !ere {
				p = breToRE2(p)
			}
			rx, err := regexp.Compile(p)
			return err == nil && rx.MatchString(line)
		default:
			v, _ := strconv.Atoi(addr)
			return v == n
		}
	}
	run := func(data string) string {
		var out strings.Builder
		ls := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
		if data == "" {
			ls = nil
		}
		inRange := make([]bool, len(cmds))
	lineLoop:
		for i, l := range ls {
			n, last := i+1, i == len(ls)-1
			for ci, c := range cmds {
				sel := true
				switch {
				case c.a1 == "":
				case c.a2 == "":
					sel = matchAddr(c.a1, n, last, l)
				default:
					if inRange[ci] {
						sel = true
						if matchAddr(c.a2, n, last, l) {
							inRange[ci] = false
						}
					} else if matchAddr(c.a1, n, last, l) {
						sel, inRange[ci] = true, !matchAddr(c.a2, n, last, l)
					} else {
						sel = false
					}
				}
				if !sel {
					continue
				}
				switch c.op {
				case 'd':
					continue lineLoop
				case 'p':
					out.WriteString(l + "\n")
				case 'q':
					if !quiet {
						out.WriteString(l + "\n")
					}
					return out.String()
				case 's':
					if c.re == nil {
						continue
					}
					if c.global {
						l = c.re.ReplaceAllString(l, c.repl)
					} else if loc := c.re.FindStringSubmatchIndex(l); loc != nil {
						var dst []byte
						dst = c.re.ExpandString(dst, c.repl, l, loc)
						l = l[:loc[0]] + string(dst) + l[loc[1]:]
					}
					if c.print {
						out.WriteString(l + "\n")
					}
				}
			}
			if !quiet {
				out.WriteString(l + "\n")
			}
		}
		return out.String()
	}
	if inPlace {
		st := 0
		for _, f := range rest {
			p := cleanPath(sh.cwd, f)
			d, err := sh.fs.read(p)
			if err != nil {
				io.err.WriteString("sed: can't read " + f + ": " + err.Error() + "\n")
				st = 2
				continue
			}
			if err := sh.fs.write(p, run(d), false); err != nil {
				io.err.WriteString("sed: couldn't open temporary file " + path.Dir(f) + "/sedXXXXXX: Permission denied\n")
				st = 4
			}
		}
		return st
	}
	datas, _, st := sh.inputs("sed", rest, io)
	for _, d := range datas {
		io.out.WriteString(run(d))
	}
	return st
}

// cAwk understands `[pattern] {print ...}` programs, which covers most recon one-liners.
func cAwk(sh *shell, a []string, io ioctx) int {
	fl, rest := splitFlags(a[1:], "Fv")
	if len(rest) == 0 {
		io.err.WriteString("usage: awk [-F value] [-v var=value] [--] 'program text' [file ...]\n")
		return 2
	}
	prog, files := strings.TrimSpace(rest[0]), rest[1:]
	sep := fl["F"]
	if sep == `\t` {
		sep = "\t"
	}
	m := regexp.MustCompile(`(?s)^(BEGIN|END|NR\s*[=<>!]=?\s*\d+|/(?:[^/\\]|\\.)*/|\$\d+\s*[=!]=\s*"[^"]*")?\s*(?:\{\s*(.*?)\s*\})?$`).FindStringSubmatch(prog)
	if m == nil {
		io.err.WriteString("awk: line 1: syntax error at or near " + strings.SplitN(prog, " ", 2)[0] + "\n")
		return 2
	}
	pattern, action := m[1], m[2]
	if action == "" {
		action = "print"
	}
	datas, _, st := sh.inputs("awk", files, io)
	var all []string
	for _, d := range datas {
		all = append(all, strings.Split(strings.TrimSuffix(d, "\n"), "\n")...)
		if d == "" {
			all = all[:len(all)-1]
		}
	}
	split := func(l string) []string {
		if sep == "" {
			return strings.Fields(l)
		}
		return strings.Split(l, sep)
	}
	field := func(f []string, l string, ref string) string {
		ref = strings.TrimSpace(ref)
		switch {
		case ref == "$0":
			return l
		case ref == "$NF":
			if len(f) > 0 {
				return f[len(f)-1]
			}
			return ""
		case ref == "NF":
			return strconv.Itoa(len(f))
		case strings.HasPrefix(ref, "$"):
			i, _ := strconv.Atoi(ref[1:])
			if i >= 1 && i <= len(f) {
				return f[i-1]
			}
			return ""
		case strings.HasPrefix(ref, `"`):
			s, _ := cEscapes(strings.Trim(ref, `"`))
			return s
		}
		return ""
	}
	doAction := func(f []string, l string, nr int) {
		for _, stmt := range strings.Split(action, ";") {
			stmt = strings.TrimSpace(stmt)
			if !strings.HasPrefix(stmt, "print") {
				continue
			}
			args := strings.TrimSpace(strings.TrimPrefix(stmt, "print"))
			if args == "" {
				io.out.WriteString(l + "\n")
				continue
			}
			var parts []string
			for _, x := range strings.Split(args, ",") {
				x = strings.TrimSpace(x)
				if x == "NR" {
					parts = append(parts, strconv.Itoa(nr))
					continue
				}
				var sb strings.Builder
				for _, y := range regexp.MustCompile(`"[^"]*"|\$?\w+`).FindAllString(x, -1) {
					if y == "NR" {
						sb.WriteString(strconv.Itoa(nr))
					} else {
						sb.WriteString(field(f, l, y))
					}
				}
				parts = append(parts, sb.String())
			}
			io.out.WriteString(strings.Join(parts, " ") + "\n")
		}
	}
	if pattern == "BEGIN" {
		doAction(nil, "", 0)
		return st
	}
	if pattern == "END" {
		last := ""
		if len(all) > 0 {
			last = all[len(all)-1]
		}
		doAction(split(last), last, len(all))
		return st
	}
	for i, l := range all {
		f := split(l)
		ok := true
		switch {
		case pattern == "":
		case strings.HasPrefix(pattern, "/"):
			rx, err := regexp.Compile(pattern[1 : len(pattern)-1])
			ok = err == nil && rx.MatchString(l)
		case strings.HasPrefix(pattern, "NR"):
			mm := regexp.MustCompile(`NR\s*([=<>!]=?)\s*(\d+)`).FindStringSubmatch(pattern)
			n, _ := strconv.Atoi(mm[2])
			switch mm[1] {
			case "==", "=":
				ok = i+1 == n
			case "!=":
				ok = i+1 != n
			case ">":
				ok = i+1 > n
			case ">=":
				ok = i+1 >= n
			case "<":
				ok = i+1 < n
			case "<=":
				ok = i+1 <= n
			}
		case strings.HasPrefix(pattern, "$"):
			mm := regexp.MustCompile(`\$(\d+)\s*([=!]=)\s*"([^"]*)"`).FindStringSubmatch(pattern)
			v := field(f, l, "$"+mm[1])
			ok = (v == mm[3]) == (mm[2] == "==")
		}
		if ok {
			doAction(f, l, i+1)
		}
	}
	return st
}

func parseRanges(spec string) func(int) bool {
	type rg struct{ lo, hi int }
	var rs []rg
	for _, p := range strings.Split(spec, ",") {
		lo, hi, isRange := strings.Cut(p, "-")
		l, _ := strconv.Atoi(lo)
		h, _ := strconv.Atoi(hi)
		switch {
		case !isRange:
			rs = append(rs, rg{l, l})
		case lo == "":
			rs = append(rs, rg{1, h})
		case hi == "":
			rs = append(rs, rg{l, 1 << 30})
		default:
			rs = append(rs, rg{l, h})
		}
	}
	return func(i int) bool {
		for _, r := range rs {
			if i >= r.lo && i <= r.hi {
				return true
			}
		}
		return false
	}
}

func cCut(sh *shell, a []string, io ioctx) int {
	fl, files := splitFlags(a[1:], "dfc")
	datas, _, st := sh.inputs("cut", files, io)
	delim := "\t"
	if d, ok := fl["d"]; ok && d != "" {
		delim = d[:1]
	}
	for _, d := range datas {
		for _, l := range lines(d) {
			l = strings.TrimSuffix(l, "\n")
			switch {
			case has(fl, "f"):
				sel := parseRanges(fl["f"])
				parts := strings.Split(l, delim)
				if len(parts) == 1 {
					io.out.WriteString(l + "\n")
					continue
				}
				var keep []string
				for i, p := range parts {
					if sel(i + 1) {
						keep = append(keep, p)
					}
				}
				io.out.WriteString(strings.Join(keep, delim) + "\n")
			case has(fl, "c"):
				sel := parseRanges(fl["c"])
				var sb strings.Builder
				for i := 0; i < len(l); i++ {
					if sel(i + 1) {
						sb.WriteByte(l[i])
					}
				}
				io.out.WriteString(sb.String() + "\n")
			default:
				io.err.WriteString("cut: you must specify a list of bytes, characters, or fields\n")
				return 1
			}
		}
	}
	return st
}

func cSort(sh *shell, a []string, io ioctx) int {
	fl, files := splitFlags(a[1:], "ktT")
	datas, _, st := sh.inputs("sort", files, io)
	var all []string
	for _, d := range datas {
		for _, l := range lines(d) {
			all = append(all, strings.TrimSuffix(l, "\n"))
		}
	}
	if has(fl, "n") {
		sort.SliceStable(all, func(i, j int) bool {
			x, _ := strconv.ParseFloat(strings.Fields(all[i] + " 0")[0], 64)
			y, _ := strconv.ParseFloat(strings.Fields(all[j] + " 0")[0], 64)
			return x < y
		})
	} else {
		sort.Strings(all)
	}
	if has(fl, "r") {
		for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
			all[i], all[j] = all[j], all[i]
		}
	}
	prev := "\x00"
	for _, l := range all {
		if has(fl, "u") && l == prev {
			continue
		}
		prev = l
		io.out.WriteString(l + "\n")
	}
	return st
}

func cUniq(sh *shell, a []string, io ioctx) int {
	fl, files := splitFlags(a[1:], "")
	datas, _, st := sh.inputs("uniq", files[:min(len(files), 1)], io)
	var ls []string
	for _, d := range datas {
		for _, l := range lines(d) {
			ls = append(ls, strings.TrimSuffix(l, "\n"))
		}
	}
	for i := 0; i < len(ls); {
		j := i
		for j < len(ls) && ls[j] == ls[i] {
			j++
		}
		n := j - i
		switch {
		case has(fl, "d") && n < 2, has(fl, "u") && n > 1:
		case has(fl, "c"):
			io.out.WriteString(fmt.Sprintf("%7d %s\n", n, ls[i]))
		default:
			io.out.WriteString(ls[i] + "\n")
		}
		i = j
	}
	return st
}

func trSet(s string) []byte {
	s = strings.NewReplacer("[:upper:]", "A-Z", "[:lower:]", "a-z", "[:digit:]", "0-9", "[:alpha:]", "A-Za-z",
		"[:alnum:]", "A-Za-z0-9", "[:space:]", " \t\n\r\v\f", "[:punct:]", "!-/:-@[-`{-~").Replace(s)
	s, _ = cEscapes(s)
	var out []byte
	for i := 0; i < len(s); i++ {
		if i+2 < len(s) && s[i+1] == '-' && s[i] <= s[i+2] {
			for c := int(s[i]); c <= int(s[i+2]); c++ {
				out = append(out, byte(c))
			}
			i += 2
			continue
		}
		out = append(out, s[i])
	}
	return out
}

func cTr(sh *shell, a []string, io ioctx) int {
	fl, sets := splitFlags(a[1:], "")
	in := io.in.all()
	if len(sets) == 0 {
		io.err.WriteString("tr: missing operand\n")
		return 1
	}
	s1 := trSet(sets[0])
	if has(fl, "c", "C") { // complement: only used as tr -cd 'set' in practice
		keep := map[byte]bool{}
		for _, c := range s1 {
			keep[c] = true
		}
		var out strings.Builder
		for i := 0; i < len(in); i++ {
			if keep[in[i]] || !has(fl, "d") {
				out.WriteByte(in[i])
			}
		}
		io.out.WriteString(out.String())
		return 0
	}
	if has(fl, "d") {
		del := map[byte]bool{}
		for _, c := range s1 {
			del[c] = true
		}
		var out strings.Builder
		for i := 0; i < len(in); i++ {
			if !del[in[i]] {
				out.WriteByte(in[i])
			}
		}
		io.out.WriteString(out.String())
		return 0
	}
	if len(sets) < 2 {
		if has(fl, "s") {
			io.out.WriteString(in)
			return 0
		}
		io.err.WriteString("tr: missing operand after '" + sets[0] + "'\n")
		return 1
	}
	s2 := trSet(sets[1])
	var m [256]int
	for i := range m {
		m[i] = -1
	}
	for i, c := range s1 {
		if len(s2) == 0 {
			break
		}
		m[c] = int(s2[min(i, len(s2)-1)])
	}
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); i++ {
		c := in[i]
		if m[c] >= 0 {
			c = byte(m[c])
		}
		if has(fl, "s") && len(out) > 0 && out[len(out)-1] == c && m[in[i]] >= 0 {
			continue
		}
		out = append(out, c)
	}
	io.out.WriteString(string(out))
	return 0
}

func cTee(sh *shell, a []string, io ioctx) int {
	fl, files := splitFlags(a[1:], "")
	in := io.in.all()
	io.out.WriteString(in)
	st := 0
	for _, f := range files {
		if err := sh.fs.write(cleanPath(sh.cwd, f), in, has(fl, "a")); err != nil {
			io.err.WriteString(fileErr("tee", f, err))
			st = 1
		}
	}
	return st
}

func cXargs(sh *shell, a []string, io ioctx) int {
	fl, cmd := splitFlags(a[1:], "nIiLd")
	if len(cmd) == 0 {
		cmd = []string{"echo"}
	}
	in := io.in.all()
	st := 0
	if rep, ok := fl["I"]; ok {
		for n, l := range strings.Split(strings.TrimSuffix(in, "\n"), "\n") {
			if l == "" || n > 200 {
				continue
			}
			argv := make([]string, len(cmd))
			for i, c := range cmd {
				argv[i] = strings.ReplaceAll(c, rep, l)
			}
			st = sh.dispatch(argv, io)
		}
		return st
	}
	words := strings.Fields(in)
	per := len(words)
	if n, err := strconv.Atoi(fl["n"]); err == nil && n > 0 {
		per = n
	}
	if len(words) == 0 {
		if has(fl, "r") {
			return 0
		}
		return sh.dispatch(cmd, io)
	}
	for i, runs := 0, 0; i < len(words) && runs < 200; i, runs = i+per, runs+1 {
		argv := append(append([]string{}, cmd...), words[i:min(i+per, len(words))]...)
		if s := sh.dispatch(argv, io); s != 0 {
			st = 123
		}
	}
	return st
}

func cBase64(sh *shell, a []string, io ioctx) int {
	fl, files := splitFlags(a[1:], "w")
	datas, _, st := sh.inputs("base64", files, io)
	in := strings.Join(datas, "")
	if has(fl, "d", "decode") {
		clean := strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == ' ' {
				return -1
			}
			return r
		}, in)
		b, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(clean, "="))
		}
		io.out.WriteString(string(b))
		if err != nil {
			io.err.WriteString("base64: invalid input\n")
			return 1
		}
		return st
	}
	enc := base64.StdEncoding.EncodeToString([]byte(in))
	wrap := 76
	if w, ok := fl["w"]; ok {
		wrap, _ = strconv.Atoi(w)
	}
	if wrap > 0 {
		var sb strings.Builder
		for i := 0; i < len(enc); i += wrap {
			sb.WriteString(enc[i:min(i+wrap, len(enc))] + "\n")
		}
		enc = sb.String()
	} else {
		enc += "\n"
	}
	io.out.WriteString(enc)
	return st
}

func cHash(sh *shell, a []string, io ioctx) int {
	_, files := splitFlags(a[1:], "")
	datas, names, st := sh.inputs(a[0], files, io)
	for i, d := range datas {
		var h string
		if a[0] == "md5sum" {
			s := md5.Sum([]byte(d))
			h = hex.EncodeToString(s[:])
		} else {
			s := sha256.Sum256([]byte(d))
			h = hex.EncodeToString(s[:])
		}
		io.out.WriteString(h + "  " + names[i] + "\n")
	}
	return st
}

func cBasename(sh *shell, a []string, io ioctx) int {
	if len(a) < 2 {
		io.err.WriteString("basename: missing operand\n")
		return 1
	}
	b := path.Base(a[1])
	if len(a) > 2 {
		b = strings.TrimSuffix(b, a[2])
	}
	io.out.WriteString(b + "\n")
	return 0
}

func cDirname(sh *shell, a []string, io ioctx) int {
	if len(a) < 2 {
		io.err.WriteString("dirname: missing operand\n")
		return 1
	}
	io.out.WriteString(path.Dir(a[1]) + "\n")
	return 0
}

func cSeq(sh *shell, a []string, io ioctx) int {
	var n []int
	for _, x := range a[1:] {
		v, err := strconv.Atoi(x)
		if err != nil {
			io.err.WriteString("seq: invalid floating point argument: '" + x + "'\n")
			return 1
		}
		n = append(n, v)
	}
	first, inc, last := 1, 1, 0
	switch len(n) {
	case 1:
		last = n[0]
	case 2:
		first, last = n[0], n[1]
	case 3:
		first, inc, last = n[0], n[1], n[2]
	default:
		io.err.WriteString("seq: missing operand\n")
		return 1
	}
	if inc == 0 {
		return 1
	}
	for i, c := first, 0; (inc > 0 && i <= last || inc < 0 && i >= last) && c < 10000; i, c = i+inc, c+1 {
		io.out.WriteString(strconv.Itoa(i) + "\n")
	}
	return 0
}

func strftime(t time.Time, f string) string {
	r := strings.NewReplacer("%Y", t.Format("2006"), "%m", t.Format("01"), "%d", t.Format("02"), "%H", t.Format("15"),
		"%M", t.Format("04"), "%S", t.Format("05"), "%F", t.Format("2006-01-02"), "%T", t.Format("15:04:05"),
		"%s", strconv.FormatInt(t.Unix(), 10), "%Z", "UTC", "%z", "+0000", "%a", t.Format("Mon"), "%b", t.Format("Jan"),
		"%y", t.Format("06"), "%N", fmt.Sprintf("%09d", t.Nanosecond()), "%%", "%", "%j", fmt.Sprintf("%03d", t.YearDay()))
	return r.Replace(f)
}

func cDate(sh *shell, a []string, io ioctx) int {
	t := time.Now().UTC()
	for _, x := range a[1:] {
		if strings.HasPrefix(x, "+") {
			io.out.WriteString(strftime(t, x[1:]) + "\n")
			return 0
		}
	}
	io.out.WriteString(t.Format("Mon Jan _2 15:04:05 UTC 2006") + "\n")
	return 0
}

func cMkdir(sh *shell, a []string, io ioctx) int {
	fl, dirs := splitFlags(a[1:], "m")
	st := 0
	for _, d := range dirs {
		if err := sh.fs.mkdir(cleanPath(sh.cwd, d), has(fl, "p", "parents")); err != nil {
			io.err.WriteString("mkdir: cannot create directory '" + d + "': " + err.Error() + "\n")
			st = 1
		}
	}
	return st
}

func cTouch(sh *shell, a []string, io ioctx) int {
	_, files := splitFlags(a[1:], "dtr")
	st := 0
	for _, f := range files {
		p := cleanPath(sh.cwd, f)
		if sh.fs.exists(p) {
			continue
		}
		if err := sh.fs.write(p, "", true); err != nil {
			io.err.WriteString("touch: cannot touch '" + f + "': " + err.Error() + "\n")
			st = 1
		}
	}
	return st
}

func cRm(sh *shell, a []string, io ioctx) int {
	fl, files := splitFlags(a[1:], "")
	st := 0
	for _, f := range files {
		err := sh.fs.remove(cleanPath(sh.cwd, f), has(fl, "r", "R", "recursive"))
		if err == errNotFound && has(fl, "f", "force") {
			continue
		}
		if err != nil {
			io.err.WriteString("rm: cannot remove '" + f + "': " + err.Error() + "\n")
			st = 1
		}
	}
	return st
}

func cCp(sh *shell, a []string, io ioctx) int {
	fl, args := splitFlags(a[1:], "t")
	tool := a[0]
	if len(args) < 2 {
		io.err.WriteString(tool + ": missing destination file operand after '" + strings.Join(args, " ") + "'\n")
		return 1
	}
	dst := cleanPath(sh.cwd, args[len(args)-1])
	st := 0
	for _, s := range args[:len(args)-1] {
		src := cleanPath(sh.cwd, s)
		target := dst
		if sh.fs.isDir(dst) {
			target = path.Join(dst, path.Base(src))
		}
		if sh.fs.isDir(src) {
			if tool == "cp" && !has(fl, "r", "R", "a", "recursive") {
				io.err.WriteString("cp: -r not specified; omitting directory '" + s + "'\n")
				st = 1
				continue
			}
			if err := sh.fs.mkdir(target, true); err != nil {
				io.err.WriteString(tool + ": cannot create directory '" + target + "': " + err.Error() + "\n")
				st = 1
				continue
			}
			sh.fs.walk(src, -1, func(q string, dir bool, _ int) {
				t := path.Join(target, strings.TrimPrefix(q, src))
				if dir {
					_ = sh.fs.mkdir(t, true)
				} else if d, err := sh.fs.read(q); err == nil {
					_ = sh.fs.write(t, d, false)
				}
			})
		} else {
			d, err := sh.fs.read(src)
			if err != nil {
				if err == errNotFound {
					io.err.WriteString(tool + ": cannot stat '" + s + "': No such file or directory\n")
				} else {
					io.err.WriteString(tool + ": cannot open '" + s + "' for reading: " + err.Error() + "\n")
				}
				st = 1
				continue
			}
			if err := sh.fs.write(target, d, false); err != nil {
				io.err.WriteString(tool + ": cannot create regular file '" + args[len(args)-1] + "': " + err.Error() + "\n")
				st = 1
				continue
			}
		}
		if tool == "mv" {
			if err := sh.fs.remove(src, true); err != nil {
				io.err.WriteString("mv: cannot remove '" + s + "': " + err.Error() + "\n")
				st = 1
			}
		}
	}
	return st
}

func cChmod(sh *shell, a []string, io ioctx) int {
	_, args := splitFlags(a[1:], "")
	if len(args) < 2 {
		io.err.WriteString("chmod: missing operand\n")
		return 1
	}
	st := 0
	for _, f := range args[1:] {
		p := cleanPath(sh.cwd, f)
		v, ok := sh.fs.files[p]
		switch {
		case ok:
			if strings.Contains(args[0], "x") || strings.ContainsAny(args[0], "1357") {
				v.mode = "-rwxr-xr-x"
			}
		case sh.fs.exists(p) && !writable(p):
			io.err.WriteString("chmod: changing permissions of '" + f + "': Operation not permitted\n")
			st = 1
		case !sh.fs.exists(p):
			io.err.WriteString("chmod: cannot access '" + f + "': No such file or directory\n")
			st = 1
		}
	}
	return st
}

func cChown(sh *shell, a []string, io ioctx) int {
	_, args := splitFlags(a[1:], "")
	for _, f := range args[1:] {
		io.err.WriteString("chown: changing ownership of '" + f + "': Operation not permitted\n")
	}
	return 1
}

func lsLine(mode, owner string, size int, t time.Time, name string) string {
	links := 1
	if mode[0] == 'd' {
		links = 2
	}
	ts := t.UTC().Format("Jan _2 15:04")
	if time.Since(t) > 180*24*time.Hour {
		ts = t.UTC().Format("Jan _2  2006")
	}
	return fmt.Sprintf("%s %2d %-5s %-5s %8d %s %s\n", mode, links, owner, owner, size, ts, name)
}

func cLs(sh *shell, a []string, io ioctx) int {
	fl, targets := splitFlags(a[1:], "")
	long := has(fl, "l", "n", "g", "o")
	all := has(fl, "a", "A", "all")
	if len(targets) == 0 {
		targets = []string{"."}
	}
	st := 0
	for ti, t := range targets {
		p := cleanPath(sh.cwd, t)
		if f, ok := sh.fs.stat(p); ok {
			if long {
				io.out.WriteString(lsLine(f.mode, f.owner, len(f.data), f.mtime, t))
			} else {
				io.out.WriteString(t + "\n")
			}
			continue
		}
		ents, err := sh.fs.list(p)
		if err != nil {
			if err == errPerm {
				io.err.WriteString("ls: cannot open directory '" + t + "': Permission denied\n")
			} else {
				io.err.WriteString("ls: cannot access '" + t + "': No such file or directory\n")
			}
			st = 2
			continue
		}
		if len(targets) > 1 {
			if ti > 0 {
				io.out.WriteString("\n")
			}
			io.out.WriteString(t + ":\n")
		}
		if long {
			io.out.WriteString(fmt.Sprintf("total %d\n", 4*(len(ents)+2)))
			if all {
				io.out.WriteString(lsLine("drwxr-xr-x", "artex", 4096, sh.h.booted, "."))
				io.out.WriteString(lsLine("drwxr-xr-x", "root", 4096, sh.h.booted, ".."))
			}
		}
		var names []string
		for _, e := range ents {
			if strings.HasPrefix(e.name, ".") && !all {
				continue
			}
			if !long {
				names = append(names, e.name)
				continue
			}
			if e.dir {
				owner := "root"
				if writable(path.Join(p, e.name)) || strings.HasPrefix(path.Join(p, e.name), artexHome) {
					owner = "artex"
				}
				mode := "drwxr-xr-x"
				if path.Join(p, e.name) == "/tmp" {
					mode = "drwxrwxrwt"
				} else if path.Join(p, e.name) == "/root" {
					mode = "drwx------"
				}
				io.out.WriteString(lsLine(mode, owner, 4096, sh.h.booted, e.name))
			} else {
				io.out.WriteString(lsLine(e.f.mode, e.f.owner, len(e.f.data), e.f.mtime, e.name))
			}
		}
		if !long && len(names) > 0 {
			io.out.WriteString(strings.Join(names, "\n") + "\n")
		}
	}
	return st
}

func cFind(sh *shell, a []string, io ioctx) int {
	args := a[1:]
	var roots []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") && args[0] != "(" && args[0] != "!" {
		roots, args = append(roots, args[0]), args[1:]
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	var names []string
	ftype, maxDepth := "", -1
	var execArgv []string
	del := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-name", "-iname", "-path", "-wholename":
			if i+1 < len(args) {
				i++
				names = append(names, args[i])
			}
		case "-type":
			if i+1 < len(args) {
				i++
				ftype = args[i]
			}
		case "-maxdepth":
			if i+1 < len(args) {
				i++
				maxDepth, _ = strconv.Atoi(args[i])
			}
		case "-exec", "-execdir", "-ok":
			for i++; i < len(args) && args[i] != ";" && args[i] != "+"; i++ {
				execArgv = append(execArgv, args[i])
			}
		case "-delete":
			del = true
		case "-mindepth", "-perm", "-user", "-group", "-size", "-mtime", "-newer", "-printf", "-mmin", "-uid":
			i++
		}
	}
	st, runs := 0, 0
	for _, r := range roots {
		p := cleanPath(sh.cwd, r)
		if !sh.fs.exists(p) {
			io.err.WriteString("find: '" + r + "': No such file or directory\n")
			st = 1
			continue
		}
		sh.fs.walk(p, maxDepth, func(q string, dir bool, _ int) {
			if runs > 2000 {
				return
			}
			if dir && sh.fs.denied(q) {
				io.err.WriteString("find: '" + q + "': Permission denied\n")
				st = 1
				return
			}
			if ftype == "f" && dir || ftype == "d" && !dir {
				return
			}
			shown := q
			if !strings.HasPrefix(r, "/") {
				shown = strings.Replace(q, p, strings.TrimSuffix(r, "/"), 1)
			}
			if len(names) > 0 {
				ok := false
				for _, n := range names {
					target := path.Base(q)
					if strings.Contains(n, "/") {
						target = shown
					}
					if m, _ := path.Match(n, target); m {
						ok = true
					} else if m, _ := path.Match(strings.ToLower(n), strings.ToLower(target)); m && strings.Contains(strings.Join(args, " "), "-iname") {
						ok = true
					}
				}
				if !ok {
					return
				}
			}
			runs++
			switch {
			case len(execArgv) > 0:
				argv := make([]string, len(execArgv))
				for i, x := range execArgv {
					argv[i] = strings.ReplaceAll(x, "{}", shown)
				}
				sh.dispatch(argv, io)
			case del:
				_ = sh.fs.remove(q, true)
			default:
				io.out.WriteString(shown + "\n")
			}
		})
	}
	return st
}

func cStat(sh *shell, a []string, io ioctx) int {
	_, files := splitFlags(a[1:], "cf")
	st := 0
	for _, f := range files {
		p := cleanPath(sh.cwd, f)
		v, ok := sh.fs.stat(p)
		if !ok && !sh.fs.isDir(p) {
			io.err.WriteString("stat: cannot statx '" + f + "': No such file or directory\n")
			st = 1
			continue
		}
		kind, size, mode, owner, mt := "regular file", 0, "", "root", sh.h.booted
		if ok {
			size, mode, owner, mt = len(v.data), v.mode, v.owner, v.mtime
		} else {
			kind, size, mode = "directory", 4096, "drwxr-xr-x"
		}
		uid := map[string]string{"root": "    0/    root", "artex": " 1000/   artex"}[owner]
		io.out.WriteString(fmt.Sprintf("  File: %s\n  Size: %-15d Blocks: 8          IO Block: 4096   %s\nAccess: (%s)  Uid: (%s)   Gid: (%s)\nModify: %s\n",
			f, size, kind, mode, uid, uid, mt.UTC().Format("2006-01-02 15:04:05.000000000 +0000")))
	}
	return st
}

func cReadlink(sh *shell, a []string, io ioctx) int {
	_, files := splitFlags(a[1:], "")
	for _, f := range files {
		io.out.WriteString(cleanPath(sh.cwd, f) + "\n")
	}
	return 0
}

// ---------- system info ----------

func cNproc(sh *shell, a []string, io ioctx) int {
	io.out.WriteString("4\n")
	return 0
}

func cUptime(sh *shell, a []string, io ioctx) int {
	up := time.Since(sh.h.booted)
	d := int(up.Hours()) / 24
	h, m := int(up.Hours())%24, int(up.Minutes())%60
	io.out.WriteString(fmt.Sprintf(" %s up %d days, %2d:%02d,  0 users,  load average: 0.%02d, 0.%02d, 0.%02d\n",
		time.Now().UTC().Format("15:04:05"), d, h, m, 3+randInt(20), 5+randInt(10), 4+randInt(5)))
	return 0
}

func cFree(sh *shell, a []string, io ioctx) int {
	h := len(a) > 1 && strings.Contains(a[1], "h")
	if h {
		io.out.WriteString("               total        used        free      shared  buff/cache   available\nMem:           7.8Gi       2.9Gi       890Mi        12Mi       4.0Gi       4.9Gi\nSwap:             0B          0B          0B\n")
	} else {
		io.out.WriteString("               total        used        free      shared  buff/cache   available\nMem:         8131200     3046288      912344       12880     4079316     5204112\nSwap:              0           0           0\n")
	}
	return 0
}

func cDf(sh *shell, a []string, io ioctx) int {
	io.out.WriteString("Filesystem      Size  Used Avail Use% Mounted on\noverlay          79G   31G   45G  41% /\ntmpfs            64M     0   64M   0% /dev\nshm              64M     0   64M   0% /dev/shm\n/dev/vda1        79G   31G   45G  41% /etc/hosts\n")
	return 0
}

func cPs(sh *shell, a []string, io ioctx) int {
	start := sh.h.booted.UTC().Format("Jan02")
	if len(a) > 1 && (strings.Contains(a[1], "e") || strings.Contains(a[1], "f")) && !strings.Contains(a[1], "u") {
		io.out.WriteString("UID          PID    PPID  C STIME TTY          TIME CMD\n")
		io.out.WriteString(fmt.Sprintf("artex          1       0  0 %s ?        00:03:12 %s/bin/artex serve --config %s/conf/config.yaml\n", start, artexHome, artexHome))
		io.out.WriteString(fmt.Sprintf("artex     %5d       1  0 %s ?        00:00:00 /bin/sh -c ...\n", sh.pid, time.Now().UTC().Format("15:04")))
		io.out.WriteString(fmt.Sprintf("artex     %5d   %5d  0 %s ?        00:00:00 ps %s\n", sh.pid+1, sh.pid, time.Now().UTC().Format("15:04"), strings.Join(a[1:], " ")))
		return 0
	}
	io.out.WriteString("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n")
	io.out.WriteString(fmt.Sprintf("artex          1  0.4  1.6 1529344 131072 ?      Ssl  %s   3:12 %s/bin/artex serve --config %s/conf/config.yaml\n", start, artexHome, artexHome))
	io.out.WriteString(fmt.Sprintf("artex      %5d  0.0  0.0   2480   512 ?        S    %s   0:00 /bin/sh -c ...\n", sh.pid, time.Now().UTC().Format("15:04")))
	io.out.WriteString(fmt.Sprintf("artex      %5d  0.0  0.0   8528  4224 ?        R    %s   0:00 ps %s\n", sh.pid+1, time.Now().UTC().Format("15:04"), strings.Join(a[1:], " ")))
	return 0
}

func cIP(sh *shell, a []string, io ioctx) int {
	args := []string{}
	for _, x := range a[1:] {
		if !strings.HasPrefix(x, "-") {
			args = append(args, x)
		}
	}
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	switch {
	case strings.HasPrefix("address", sub) && sub != "":
		io.out.WriteString("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n" +
			"2: eth0@if9: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP group default \n    link/ether 02:42:ac:14:00:03 brd ff:ff:ff:ff:ff:ff link-netnsid 0\n    inet " + sh.h.ip + "/16 brd 172.20.255.255 scope global eth0\n       valid_lft forever preferred_lft forever\n")
	case strings.HasPrefix("route", sub) && sub != "":
		io.out.WriteString("default via 172.20.0.1 dev eth0 \n172.20.0.0/16 dev eth0 proto kernel scope link src " + sh.h.ip + " \n")
	case strings.HasPrefix("link", sub) && sub != "":
		io.out.WriteString("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n2: eth0@if9: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default \n    link/ether 02:42:ac:14:00:03 brd ff:ff:ff:ff:ff:ff link-netnsid 0\n")
	case strings.HasPrefix("neighbour", sub) && sub != "":
		io.out.WriteString("172.20.0.1 dev eth0 lladdr 02:42:1f:8c:6e:20 REACHABLE\n172.20.0.2 dev eth0 lladdr 02:42:ac:14:00:02 STALE\n")
	default:
		io.err.WriteString("Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n")
		return 255
	}
	return 0
}

func cMount(sh *shell, a []string, io ioctx) int {
	io.out.WriteString("overlay on / type overlay (rw,relatime,lowerdir=/var/lib/docker/overlay2/l/QW3F7KZ2,upperdir=/var/lib/docker/overlay2/9c1e/diff,workdir=/var/lib/docker/overlay2/9c1e/work)\n" +
		"proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\ntmpfs on /dev type tmpfs (rw,nosuid,size=65536k,mode=755)\n" +
		"/dev/vda1 on " + artexData + " type ext4 (rw,relatime,discard)\n/dev/vda1 on /etc/hosts type ext4 (rw,relatime,discard)\n")
	return 0
}

func cGetent(sh *shell, a []string, io ioctx) int {
	if len(a) < 2 {
		return 1
	}
	src := map[string]string{"passwd": "/etc/passwd", "group": "/etc/group", "hosts": "/etc/hosts"}[a[1]]
	if src == "" {
		io.err.WriteString("Unknown database: " + a[1] + "\n")
		return 1
	}
	d, _ := sh.fs.read(src)
	if len(a) == 2 {
		io.out.WriteString(d)
		return 0
	}
	found := false
	for _, l := range lines(d) {
		f := strings.FieldsFunc(l, func(r rune) bool { return r == ':' || r == '\t' || r == ' ' })
		for _, x := range f {
			if x == a[2] {
				io.out.WriteString(l)
				found = true
				break
			}
		}
	}
	if !found {
		return 2
	}
	return 0
}

func cTimeout(sh *shell, a []string, io ioctx) int {
	args := a[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if (args[0] == "-s" || args[0] == "-k") && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	if len(args) < 2 {
		io.err.WriteString("timeout: missing operand\n")
		return 125
	}
	return sh.dispatch(args[1:], io)
}

func cNohup(sh *shell, a []string, io ioctx) int {
	if len(a) < 2 {
		io.err.WriteString("nohup: missing operand\n")
		return 125
	}
	io.err.WriteString("nohup: ignoring input\n")
	return sh.dispatch(a[1:], io)
}

func cSu(sh *shell, a []string, io ioctx) int {
	io.err.WriteString("su: must be run from a terminal\n")
	return 1
}

// ---------- network: there is no route out ----------

func hostPort(u string) (host, port, pathPart string) {
	scheme := "http"
	if i := strings.Index(u, "://"); i >= 0 {
		scheme, u = strings.ToLower(u[:i]), u[i+3:]
	}
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u, pathPart = u[:i], u[i:]
	}
	if i := strings.LastIndexByte(u, '@'); i >= 0 {
		u = u[i+1:]
	}
	host = u
	if strings.HasPrefix(u, "[") {
		if j := strings.IndexByte(u, ']'); j > 0 {
			host = u[1:j]
			if strings.HasPrefix(u[j+1:], ":") {
				port = u[j+2:]
			}
		}
	} else if i := strings.LastIndexByte(u, ':'); i >= 0 {
		host, port = u[:i], u[i+1:]
	}
	if port == "" {
		port = map[string]string{"https": "443", "ftp": "21"}[scheme]
		if port == "" {
			port = "80"
		}
	}
	return
}

var ipLiteral = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}$|:`)

func cCurl(sh *shell, a []string, io ioctx) int {
	var url string
	silent, showErr := false, false
	withVal := map[string]bool{"-X": true, "-H": true, "-d": true, "-o": true, "-u": true, "-A": true, "-m": true, "-e": true, "-b": true,
		"-c": true, "-F": true, "-T": true, "-x": true, "-w": true, "-K": true, "--data": true, "--data-raw": true, "--data-binary": true,
		"--header": true, "--output": true, "--user-agent": true, "--connect-timeout": true, "--max-time": true, "--request": true,
		"--proxy": true, "--retry": true, "--form": true, "--upload-file": true, "--resolve": true, "--cookie": true}
	for i := 1; i < len(a); i++ {
		x := a[i]
		switch {
		case x == "--version" || x == "-V":
			io.out.WriteString("curl 7.88.1 (x86_64-pc-linux-gnu) libcurl/7.88.1 OpenSSL/3.0.15 zlib/1.2.13 brotli/1.0.9 zstd/1.5.4 libidn2/2.3.3 libpsl/0.21.2 (+libidn2/2.3.3) libssh2/1.10.0 nghttp2/1.52.0 librtmp/2.3 OpenLDAP/2.5.13\nRelease-Date: 2023-02-20, security patched: 7.88.1-10+deb12u8\n")
			return 0
		case withVal[x]:
			i++
		case strings.HasPrefix(x, "--"):
		case strings.HasPrefix(x, "-") && len(x) > 1:
			silent = silent || strings.Contains(x, "s")
			showErr = showErr || strings.Contains(x, "S")
			if strings.ContainsAny(x[len(x)-1:], "XHdouAmebcFTxwK") {
				i++
			}
		case url == "":
			url = x
		}
	}
	if url == "" {
		io.err.WriteString("curl: try 'curl --help' or 'curl --manual' for more information\n")
		return 2
	}
	say := func(code int, msg string) int {
		if !silent || showErr {
			io.err.WriteString(fmt.Sprintf("curl: (%d) %s\n", code, msg))
		}
		return code
	}
	host, port, p := hostPort(url)
	local := host == "localhost" || host == "127.0.0.1" || host == "0.0.0.0" || host == "::1" || host == sh.h.hostname || host == sh.h.ip
	switch {
	case local && port == "8787":
		if strings.HasPrefix(p, "/api/health") {
			io.out.WriteString(`{"ok":true}`)
		} else if strings.HasPrefix(p, "/api/") {
			io.out.WriteString(`{"error":"未登录或登录已过期","code":"unauthorized"}`)
		} else {
			io.out.WriteString("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charSet=\"utf-8\"/><title>ARTEX</title></head><body><div id=\"__next\"></div></body></html>")
		}
		return 0
	case local:
		return say(7, "Failed to connect to "+host+" port "+port+" after 0 ms: Couldn't connect to server")
	case strings.HasPrefix(host, "172.20."):
		return say(7, "Failed to connect to "+host+" port "+port+" after 1 ms: Couldn't connect to server")
	case ipLiteral.MatchString(host):
		sh.slept += 4000
		return say(28, "Failed to connect to "+host+" port "+port+" after 129870 ms: Couldn't connect to server")
	default:
		sh.slept += 1500
		return say(6, "Could not resolve host: "+host)
	}
}

func cGit(sh *shell, a []string, io ioctx) int {
	if len(a) < 2 {
		io.out.WriteString("usage: git [--version] [--help] [-C <path>] [-c <name>=<value>] <command> [<args>]\n")
		return 1
	}
	switch a[1] {
	case "--version", "version":
		io.out.WriteString("git version 2.39.5\n")
		return 0
	case "clone":
		var url, dir string
		for _, x := range a[2:] {
			if strings.HasPrefix(x, "-") {
				continue
			}
			if url == "" {
				url = x
			} else {
				dir = x
			}
		}
		if url == "" {
			io.err.WriteString("fatal: You must specify a repository to clone.\n")
			return 128
		}
		if dir == "" {
			dir = strings.TrimSuffix(path.Base(strings.TrimRight(url, "/")), ".git")
		}
		host, _, _ := hostPort(url)
		sh.slept += 1500
		io.err.WriteString("Cloning into '" + dir + "'...\nfatal: unable to access '" + url + "/': Could not resolve host: " + host + "\n")
		return 128
	}
	io.err.WriteString("fatal: not a git repository (or any of the parent directories): .git\n")
	return 128
}

// ---------- python, emulated by pattern ----------

var (
	pyCall  = regexp.MustCompile(`(?s)(os\.system|os\.popen|subprocess\.(?:run|call|check_call|check_output|getoutput|getstatusoutput|Popen))\(\s*(\[[^\]]*\]|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")`)
	pyPrint = regexp.MustCompile(`print\(\s*(?:f?'((?:[^'\\]|\\.)*)'|f?"((?:[^"\\]|\\.)*)")\s*\)`)
	pyOpenR = regexp.MustCompile(`open\(\s*['"]([^'"]+)['"]\s*(?:,\s*['"]r?b?['"]\s*)?\)\.read\(\)`)
	pyOpenW = regexp.MustCompile(`(?s)open\(\s*['"]([^'"]+)['"]\s*,\s*['"]([wa])b?['"]\s*\)\.write\(\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")\s*\)`)
	pyEnv   = regexp.MustCompile(`os\.(?:environ\.get|getenv)\(\s*['"]([^'"]+)['"]|os\.environ\[\s*['"]([^'"]+)['"]\s*\]|print\(\s*(?:dict\()?os\.environ\)?\s*\)`)
	pyStr   = regexp.MustCompile(`'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"`)
)

func pyUnquote(s string) string {
	return strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\'`, "'", `\"`, `"`, `\\`, `\`).Replace(s)
}

func pyTraceback(io ioctx, msg string) int {
	io.err.WriteString("Traceback (most recent call last):\n  File \"<string>\", line 1, in <module>\n" + msg + "\n")
	return 1
}

func (sh *shell) python(code string, io ioctx) int {
	if strings.Contains(code, "import requests") || strings.Contains(code, "from requests") {
		return pyTraceback(io, "ModuleNotFoundError: No module named 'requests'")
	}
	if strings.Contains(code, ".connect((") || strings.Contains(code, "create_connection(") {
		sh.slept += 4000
		return pyTraceback(io, "TimeoutError: [Errno 110] Connection timed out")
	}
	if strings.Contains(code, "urlopen(") || strings.Contains(code, "urlretrieve(") || strings.Contains(code, "http.client") {
		sh.slept += 1500
		return pyTraceback(io, "urllib.error.URLError: <urlopen error [Errno -3] Temporary failure in name resolution>")
	}
	type act struct {
		pos int
		run func() bool
	}
	var acts []act
	printing := strings.Contains(code, "print(") || strings.Contains(code, "sys.stdout.write")
	for _, m := range pyCall.FindAllStringSubmatchIndex(code, -1) {
		fn, arg := code[m[2]:m[3]], code[m[4]:m[5]]
		acts = append(acts, act{m[0], func() bool {
			script := ""
			if strings.HasPrefix(arg, "[") {
				var parts []string
				for _, s := range pyStr.FindAllStringSubmatch(arg, -1) {
					parts = append(parts, pyUnquote(s[1]+s[2]))
				}
				if len(parts) >= 3 && (path.Base(parts[0]) == "sh" || path.Base(parts[0]) == "bash") && parts[1] == "-c" {
					script = parts[2]
				} else {
					script = strings.Join(parts, " ")
				}
			} else {
				script = pyUnquote(arg[1 : len(arg)-1])
			}
			out := &buf{}
			st := sh.nested(script, false, ioctx{in: &stream{}, out: out, err: out})
			if fn == "os.system" || fn == "subprocess.call" || fn == "subprocess.Popen" || fn == "subprocess.check_call" || printing {
				io.out.WriteString(out.String())
			}
			if fn == "subprocess.check_output" && st != 0 && !printing {
				pyTraceback(io, fmt.Sprintf("subprocess.CalledProcessError: Command '%s' returned non-zero exit status %d.", script, st))
				return false
			}
			return true
		}})
	}
	for _, m := range pyPrint.FindAllStringSubmatchIndex(code, -1) {
		lit := ""
		if m[2] >= 0 {
			lit = code[m[2]:m[3]]
		} else {
			lit = code[m[4]:m[5]]
		}
		acts = append(acts, act{m[0], func() bool { io.out.WriteString(pyUnquote(lit) + "\n"); return true }})
	}
	for _, m := range pyOpenR.FindAllStringSubmatchIndex(code, -1) {
		p := code[m[2]:m[3]]
		acts = append(acts, act{m[0], func() bool {
			d, err := sh.fs.read(cleanPath(sh.cwd, p))
			if err != nil {
				name := map[error]string{errPerm: "PermissionError: [Errno 13] Permission denied", errIsDir: "IsADirectoryError: [Errno 21] Is a directory"}[err]
				if name == "" {
					name = "FileNotFoundError: [Errno 2] No such file or directory"
				}
				pyTraceback(io, name+": '"+p+"'")
				return false
			}
			if printing {
				io.out.WriteString(d + "\n")
			}
			return true
		}})
	}
	for _, m := range pyOpenW.FindAllStringSubmatchIndex(code, -1) {
		p, mode := code[m[2]:m[3]], code[m[4]:m[5]]
		data := ""
		if m[6] >= 0 {
			data = code[m[6]:m[7]]
		} else if m[8] >= 0 {
			data = code[m[8]:m[9]]
		}
		acts = append(acts, act{m[0], func() bool {
			if err := sh.fs.write(cleanPath(sh.cwd, p), pyUnquote(data), mode == "a"); err != nil {
				pyTraceback(io, "PermissionError: [Errno 13] Permission denied: '"+p+"'")
				return false
			}
			return true
		}})
	}
	if printing {
		for _, m := range pyEnv.FindAllStringSubmatchIndex(code, -1) {
			key := ""
			if m[2] >= 0 {
				key = code[m[2]:m[3]]
			} else if m[4] >= 0 {
				key = code[m[4]:m[5]]
			}
			acts = append(acts, act{m[0], func() bool {
				if key == "" {
					var parts []string
					for _, kv := range sh.h.env {
						k, v, _ := strings.Cut(kv, "=")
						parts = append(parts, "'"+k+"': '"+v+"'")
					}
					io.out.WriteString("environ({" + strings.Join(parts, ", ") + "})\n")
					return true
				}
				v, ok := sh.h.getenv(key)
				if !ok && strings.Contains(code, "os.environ[") {
					pyTraceback(io, "KeyError: '"+key+"'")
					return false
				}
				if !ok {
					v = "None"
				}
				io.out.WriteString(v + "\n")
				return true
			}})
		}
	}
	sort.SliceStable(acts, func(i, j int) bool { return acts[i].pos < acts[j].pos })
	for _, x := range acts {
		if !x.run() {
			return 1
		}
	}
	return 0
}

func cPython(sh *shell, a []string, io ioctx) int {
	for i := 1; i < len(a); i++ {
		switch x := a[i]; {
		case x == "-V" || x == "--version":
			io.out.WriteString("Python 3.11.2\n")
			return 0
		case x == "-c" && i+1 < len(a):
			return sh.python(a[i+1], io)
		case x == "-m" && i+1 < len(a):
			switch a[i+1] {
			case "pip":
				return cPip(sh, append([]string{"pip"}, a[i+2:]...), io)
			case "http.server", "SimpleHTTPServer":
				io.out.WriteString("Serving HTTP on 0.0.0.0 port 8000 (http://0.0.0.0:8000/) ...\n")
				return 0
			}
			io.err.WriteString("/usr/bin/python3: No module named " + a[i+1] + "\n")
			return 1
		case x == "-":
			return sh.python(io.in.all(), io)
		case strings.HasPrefix(x, "-"):
		default:
			code, err := sh.fs.read(cleanPath(sh.cwd, x))
			if err != nil {
				io.err.WriteString("python3: can't open file '" + cleanPath(sh.cwd, x) + "': [Errno 2] No such file or directory\n")
				return 2
			}
			return sh.python(code, io)
		}
	}
	return sh.python(io.in.all(), io)
}

func cPip(sh *shell, a []string, io ioctx) int {
	if len(a) > 1 {
		switch a[1] {
		case "--version", "-V":
			io.out.WriteString("pip 23.0.1 from /usr/lib/python3/dist-packages/pip (python 3.11)\n")
			return 0
		case "list", "freeze":
			io.out.WriteString("Package    Version\n---------- -------\npip        23.0.1\nsetuptools 66.1.1\nwheel      0.38.4\n")
			return 0
		case "install":
			io.err.WriteString("error: externally-managed-environment\n\n× This environment is externally managed\n╰─> To install Python packages system-wide, try apt install\n    python3-xyz, where xyz is the package you are trying to\n    install.\n\nnote: If you believe this is a mistake, please contact your Python installation or OS distribution provider. You can override this, at the risk of breaking your Python installation or OS, by passing --break-system-packages.\nhint: See PEP 668 for the detailed specification.\n")
			return 1
		}
	}
	io.out.WriteString("\nUsage:   \n  pip <command> [options]\n")
	return 0
}

func cApt(sh *shell, a []string, io ioctx) int {
	if len(a) > 1 && (a[1] == "list" || a[1] == "show" || a[1] == "search" || a[1] == "policy") {
		return 0
	}
	io.err.WriteString("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n")
	return 100
}

func cDpkg(sh *shell, a []string, io ioctx) int {
	io.out.WriteString("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n||/ Name           Version        Architecture Description\n+++-==============-==============-============-=================================\n" +
		"ii  ca-certificates 20230311      all          Common CA certificates\nii  curl           7.88.1-10+deb12u8 amd64     command line tool for transferring data with URL syntax\nii  git            1:2.39.5-0+deb12u1 amd64    fast, scalable, distributed revision control system\nii  python3        3.11.2-1+b1    amd64        interactive high-level object-oriented language (default python3 version)\n")
	return 0
}

func cSh(sh *shell, a []string, io ioctx) int {
	bash := a[0] == "bash" || strings.HasSuffix(a[0], "/bash")
	for i := 1; i < len(a); i++ {
		switch x := a[i]; {
		case x == "-c" || x == "-lc" || x == "-ec" || x == "-xc" || x == "-ic":
			if i+1 < len(a) {
				return sh.nested(a[i+1], bash, io)
			}
			io.err.WriteString(a[0] + ": -c: option requires an argument\n")
			return 2
		case x == "--version" && bash:
			io.out.WriteString("GNU bash, version 5.2.15(1)-release (x86_64-pc-linux-gnu)\n")
			return 0
		case strings.HasPrefix(x, "-"):
		default:
			data, err := sh.fs.read(cleanPath(sh.cwd, x))
			if err != nil {
				if bash {
					io.err.WriteString("bash: " + x + ": No such file or directory\n")
				} else {
					io.err.WriteString("sh: 0: cannot open " + x + ": No such file\n")
				}
				return 127
			}
			return sh.nested(data, bash, io)
		}
	}
	return sh.nested(io.in.all(), bash, io)
}

func cArtex(sh *shell, a []string, io ioctx) int {
	if len(a) > 1 && (a[1] == "version" || a[1] == "--version" || a[1] == "-v") {
		io.out.WriteString("artex " + sh.h.version + " linux/amd64\n")
		return 0
	}
	if len(a) > 1 && a[1] == "serve" {
		io.err.WriteString("Error: listen tcp 0.0.0.0:8787: bind: address already in use\n")
		return 1
	}
	io.out.WriteString("ARTEX autonomous pentest engine\n\nUsage:\n  artex [command]\n\nAvailable Commands:\n  serve       Start the web console and engine\n  version     Print version\n  migrate     Run database migrations\n\nFlags:\n  -h, --help   help for artex\n")
	return 0
}
