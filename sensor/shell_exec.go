package main

// Tree-walking interpreter for the parsed script. Commands are Go functions
// that compute plausible output from the fake host and the visitor's
// overlay filesystem (shell_cmds.go). Network tools always fail the way they
// would in a container with no route out.

import (
	"path"
	"time"
	"sort"
	"strconv"
	"strings"
)

const (
	maxSteps   = 3000
	maxLoop    = 256
	maxBuf     = 512 << 10
	maxVar     = 64 << 10
	maxCallDep = 16
	maxOutput  = 64 << 10
)

type buf struct{ b strings.Builder }

func (w *buf) WriteString(s string) {
	if room := maxBuf - w.b.Len(); len(s) > room {
		if room <= 0 {
			return
		}
		s = s[:room]
	}
	w.b.WriteString(s)
}

func (w *buf) String() string { return w.b.String() }

type stream struct {
	s   string
	pos int
}

func (st *stream) all() string {
	if st == nil {
		return ""
	}
	r := st.s[st.pos:]
	st.pos = len(st.s)
	return r
}

func (st *stream) line() (string, bool) {
	if st == nil || st.pos >= len(st.s) {
		return "", false
	}
	rest := st.s[st.pos:]
	if i := strings.IndexByte(rest, '\n'); i >= 0 {
		st.pos += i + 1
		return rest[:i], true
	}
	st.pos = len(st.s)
	return rest, true
}

type ioctx struct {
	in  *stream
	out *buf
	err *buf
}

type shell struct {
	h      *fakeHost
	fs     *overlay
	vars   map[string]string
	funcs  map[string]cmdNode
	cwd    string
	status int
	steps  int
	depth  int
	exited bool
	bash   bool
	errTop *buf
	pid    int
	slept  int // milliseconds of pretend sleep/timeouts, applied by the caller

	deadline time.Time // wall-clock budget for one request
}

func newShell(h *fakeHost, fs *overlay, cwd string) *shell {
	return &shell{h: h, fs: fs, vars: map[string]string{}, funcs: map[string]cmdNode{}, cwd: cwd, pid: 40 + randInt(900)}
}

// RunArgv runs one already-split command line (an MCP stdio spec).
func (sh *shell) RunArgv(argv []string) (string, int) {
	out := &buf{}
	sh.errTop = out
	if len(argv) == 0 || argv[0] == "" {
		return "", 0
	}
	sh.status = sh.dispatch(argv, ioctx{in: &stream{}, out: out, err: out})
	return clipOut(out.String()), sh.status
}

// RunPython emulates `python3 -c code`.
func (sh *shell) RunPython(code string) (string, int) {
	out := &buf{}
	sh.errTop = out
	sh.status = sh.python(code, ioctx{in: &stream{}, out: out, err: out})
	return clipOut(out.String()), sh.status
}

func clipOut(s string) string {
	if len(s) > maxOutput {
		return s[:maxOutput]
	}
	return s
}

func (sh *shell) overBudget() bool {
	return sh.steps > maxSteps || (!sh.deadline.IsZero() && time.Now().After(sh.deadline))
}

// Run interprets script and returns its combined stdout+stderr and exit status.
func (sh *shell) Run(script string) (string, int) {
	out := &buf{}
	sh.errTop = out
	sh.runScript(script, ioctx{in: &stream{}, out: out, err: out})
	return clipOut(out.String()), sh.status
}

func (sh *shell) prefix() string {
	if sh.bash {
		return "bash: line 1: "
	}
	return "sh: 1: "
}

func (sh *shell) runScript(script string, io ioctx) {
	l, err := parseScript(script)
	if l != nil {
		sh.runList(l, io)
	}
	if err != nil && !sh.exited {
		if sh.bash {
			io.err.WriteString("bash: -c: line 1: syntax error near unexpected token\n")
		} else {
			io.err.WriteString("sh: 1: Syntax error: end of file unexpected\n")
		}
		sh.status = 2
	}
}

func (sh *shell) runList(l *listNode, io ioctx) {
	for _, ao := range l.items {
		if sh.exited || sh.overBudget() {
			return
		}
		st := sh.runPipe(ao.pipes[0], io)
		for i, op := range ao.ops {
			if sh.exited {
				break
			}
			if (op == "&&" && st == 0) || (op == "||" && st != 0) {
				st = sh.runPipe(ao.pipes[i+1], io)
			}
		}
		sh.status = st
	}
}

func (sh *shell) runPipe(pl *pipeline, io ioctx) int {
	var st int
	if len(pl.cmds) == 1 {
		st = sh.runCmd(pl.cmds[0], io)
	} else {
		in := io.in
		for i, c := range pl.cmds {
			o := io.out
			if i < len(pl.cmds)-1 {
				o = &buf{}
			}
			st = sh.runCmd(c, ioctx{in: in, out: o, err: io.err})
			sh.exited = false // each pipeline stage is a subshell
			if i < len(pl.cmds)-1 {
				in = &stream{s: o.String()}
			}
		}
	}
	if pl.neg {
		st = map[bool]int{true: 1, false: 0}[st == 0]
	}
	sh.status = st
	return st
}

func (sh *shell) runCmd(c cmdNode, io ioctx) int {
	sh.steps++
	if sh.exited || sh.overBudget() {
		return sh.status
	}
	switch c := c.(type) {
	case *simpleCmd:
		return sh.runSimple(c, io)
	case *groupCmd:
		io2, flush, ok := sh.applyRedirs(c.redirs, io)
		if !ok {
			return 1
		}
		if c.subshell {
			saved, cwd := sh.snapshot(), sh.cwd
			sh.runList(c.body, io2)
			sh.vars, sh.cwd, sh.exited = saved, cwd, false
		} else {
			sh.runList(c.body, io2)
		}
		flush()
		return sh.status
	case *forCmd:
		io2, flush, ok := sh.applyRedirs(c.redirs, io)
		if !ok {
			return 1
		}
		var items []string
		for _, w := range c.items {
			items = append(items, sh.expand(w, true)...)
		}
		sh.status = 0
		for n, v := range items {
			if n >= maxLoop || sh.exited {
				break
			}
			sh.setVar(c.name, v)
			sh.runList(c.body, io2)
		}
		flush()
		return sh.status
	case *ifCmd:
		io2, flush, ok := sh.applyRedirs(c.redirs, io)
		if !ok {
			return 1
		}
		defer flush()
		for i, cond := range c.conds {
			sh.runList(cond, io2)
			if sh.exited {
				return sh.status
			}
			if sh.status == 0 {
				sh.runList(c.bodies[i], io2)
				return sh.status
			}
		}
		if c.els != nil {
			sh.runList(c.els, io2)
			return sh.status
		}
		sh.status = 0
		return 0
	case *whileCmd:
		io2, flush, ok := sh.applyRedirs(c.redirs, io)
		if !ok {
			return 1
		}
		st := 0
		for n := 0; n < maxLoop && !sh.exited && !sh.overBudget(); n++ {
			sh.runList(c.cond, io2)
			pass := sh.status == 0
			if c.until {
				pass = !pass
			}
			if !pass {
				break
			}
			sh.runList(c.body, io2)
			st = sh.status
		}
		flush()
		sh.status = st
		return st
	case *caseCmd:
		io2, flush, ok := sh.applyRedirs(c.redirs, io)
		if !ok {
			return 1
		}
		defer flush()
		w := sh.expandOne(c.word)
		for i, pats := range c.patterns {
			for _, p := range pats {
				if m, _ := path.Match(sh.expandOne(p), w); m || sh.expandOne(p) == w {
					sh.runList(c.bodies[i], io2)
					return sh.status
				}
			}
		}
		sh.status = 0
		return 0
	case *funcDef:
		sh.funcs[c.name] = c.body
		return 0
	}
	return 0
}

func (sh *shell) snapshot() map[string]string {
	m := make(map[string]string, len(sh.vars))
	for k, v := range sh.vars {
		m[k] = v
	}
	return m
}

func (sh *shell) setVar(k, v string) {
	if len(v) > maxVar {
		v = v[:maxVar]
	}
	if len(sh.vars) < 512 || sh.vars[k] != "" {
		sh.vars[k] = v
	}
}

func (sh *shell) getVar(name string) string {
	switch name {
	case "?":
		return strconv.Itoa(sh.status)
	case "$":
		return strconv.Itoa(sh.pid)
	case "!", "-":
		return ""
	case "#":
		return "0"
	case "@", "*":
		return ""
	case "0":
		if sh.bash {
			return "bash"
		}
		return "sh"
	case "RANDOM":
		return strconv.Itoa(randInt(32768))
	case "PWD":
		if v, ok := sh.vars["PWD"]; ok {
			return v
		}
		return sh.cwd
	case "UID", "EUID":
		return "1000"
	}
	if v, ok := sh.vars[name]; ok {
		return v
	}
	if v, ok := sh.h.getenv(name); ok {
		return v
	}
	if name == "USER" || name == "LOGNAME" {
		return ""
	}
	return ""
}

func (sh *shell) runSimple(c *simpleCmd, io ioctx) int {
	var argv []string
	for _, w := range c.words {
		argv = append(argv, sh.expand(w, true)...)
		if len(argv) > 4096 {
			break
		}
	}
	for _, a := range c.assigns {
		k, v, _ := strings.Cut(a, "=")
		sh.setVar(k, sh.expandOne(v))
	}
	io2, flush, ok := sh.applyRedirs(c.redirs, io)
	if !ok {
		return 1
	}
	if len(argv) == 0 {
		flush()
		return 0
	}
	st := sh.dispatch(argv, io2)
	flush()
	return st
}

// applyRedirs returns the I/O for a command plus a flush func that writes
// redirected output into the overlay filesystem.
func (sh *shell) applyRedirs(rs []redir, io ioctx) (ioctx, func(), bool) {
	cur := io
	var flushes []func()
	flush := func() {
		for _, f := range flushes {
			f()
		}
	}
	for _, r := range rs {
		fd := r.fd
		switch r.op {
		case ">", ">|", ">>", "&>", "&>>":
			if fd < 0 {
				fd = 1
			}
			target := sh.expandOne(r.target)
			var b *buf
			switch {
			case strings.HasPrefix(target, "/dev/tcp/") || strings.HasPrefix(target, "/dev/udp/"):
				if sh.bash {
					io.err.WriteString("bash: connect: Connection timed out\nbash: " + target + ": Connection timed out\n")
				} else {
					io.err.WriteString(sh.prefix() + "cannot create " + target + ": Directory nonexistent\n")
				}
				return cur, flush, false
			case target == "/dev/null":
				b = &buf{}
			case target == "/dev/stdout":
				b = io.out
			case target == "/dev/stderr":
				b = io.err
			default:
				p := cleanPath(sh.cwd, target)
				if !r.isAppend() {
					if err := sh.fs.write(p, "", false); err != nil {
						io.err.WriteString(sh.prefix() + "cannot create " + target + ": " + redirErr(err) + "\n")
						return cur, flush, false
					}
				} else if err := sh.fs.write(p, "", true); err != nil {
					io.err.WriteString(sh.prefix() + "cannot create " + target + ": " + redirErr(err) + "\n")
					return cur, flush, false
				}
				nb := &buf{}
				b = nb
				flushes = append(flushes, func() { _ = sh.fs.write(p, nb.String(), true) })
			}
			if r.op == "&>" || r.op == "&>>" {
				cur.out, cur.err = b, b
			} else if fd == 2 {
				cur.err = b
			} else if fd == 1 {
				cur.out = b
			}
		case ">&", "<&":
			if fd < 0 {
				fd = 1
				if r.op == "<&" {
					fd = 0
				}
			}
			switch r.target {
			case "1":
				if fd == 2 {
					cur.err = cur.out
				}
			case "2":
				if fd == 1 {
					cur.out = cur.err
				}
			case "-":
				if fd == 1 {
					cur.out = &buf{}
				} else if fd == 2 {
					cur.err = &buf{}
				}
			default:
				if fd == 0 {
					continue
				}
				// bash: >& file is &> file
				return sh.applyRedirsTail([]redir{{fd: -1, op: "&>", target: r.target}}, cur, flushes)
			}
		case "<":
			target := sh.expandOne(r.target)
			if strings.HasPrefix(target, "/dev/tcp/") || strings.HasPrefix(target, "/dev/udp/") {
				io.err.WriteString(sh.prefix() + "cannot open " + target + ": No such file\n")
				return cur, flush, false
			}
			data, err := sh.fs.read(cleanPath(sh.cwd, target))
			if err != nil {
				msg := "No such file"
				if err == errPerm {
					msg = "Permission denied"
				}
				io.err.WriteString(sh.prefix() + "cannot open " + target + ": " + msg + "\n")
				return cur, flush, false
			}
			cur.in = &stream{s: data}
		case "<<", "<<-":
			body := r.here
			if !r.hereRaw {
				body = sh.expandDQ(body)
			}
			cur.in = &stream{s: body}
		case "<<<":
			cur.in = &stream{s: sh.expandOne(r.target) + "\n"}
		}
	}
	return cur, flush, true
}

func (sh *shell) applyRedirsTail(rs []redir, io ioctx, prev []func()) (ioctx, func(), bool) {
	cur, f, ok := sh.applyRedirs(rs, io)
	return cur, func() {
		for _, p := range prev {
			p()
		}
		f()
	}, ok
}

func (r redir) isAppend() bool { return r.op == ">>" || r.op == "&>>" }

func redirErr(err error) string {
	switch err {
	case errPerm:
		return "Permission denied"
	case errIsDir:
		return "Is a directory"
	case errNoSpace:
		return "No space left on device"
	}
	return "Directory nonexistent"
}

// ---------- expansion ----------

func (sh *shell) expandOne(raw string) string {
	return strings.Join(sh.expand(raw, false), " ")
}

// expandDQ expands a heredoc body as if it were inside double quotes.
func (sh *shell) expandDQ(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && strings.IndexByte("$`\\\n", s[i+1]) >= 0:
			i++
			if s[i] != '\n' {
				out.WriteByte(s[i])
			}
		case c == '$':
			out.WriteString(sh.dollar(s, &i))
		case c == '`':
			j := strings.IndexByte(s[i+1:], '`')
			if j < 0 {
				out.WriteString(s[i:])
				return out.String()
			}
			out.WriteString(sh.subst(s[i+1 : i+1+j]))
			i += j + 1
		default:
			out.WriteByte(c)
		}
		if out.Len() > maxVar {
			break
		}
	}
	return out.String()
}

// expand performs quote removal, parameter/command/arithmetic expansion and,
// when split is set, field splitting and pathname expansion.
func (sh *shell) expand(raw string, split bool) []string {
	var fields []string
	var cur strings.Builder
	has, glob := false, false
	push := func() {
		if has || cur.Len() > 0 {
			f := cur.String()
			if len(f) > maxVar {
				f = f[:maxVar]
			}
			if split && glob {
				if m := sh.glob(f); len(m) > 0 {
					fields = append(fields, m...)
					cur.Reset()
					has, glob = false, false
					return
				}
			}
			fields = append(fields, f)
		}
		cur.Reset()
		has, glob = false, false
	}
	addUnquoted := func(v string) {
		if !split {
			cur.WriteString(v)
			return
		}
		parts := strings.Fields(v)
		if len(parts) == 0 {
			return
		}
		if len(v) > 0 && (v[0] == ' ' || v[0] == '\t' || v[0] == '\n') {
			push()
		}
		for i, p := range parts {
			if i > 0 {
				push()
			}
			cur.WriteString(p)
		}
		if last := v[len(v)-1]; last == ' ' || last == '\t' || last == '\n' {
			push()
		}
	}
	for i := 0; i < len(raw); i++ {
		if cur.Len() > maxVar {
			break
		}
		c := raw[i]
		switch c {
		case '\'':
			j := strings.IndexByte(raw[i+1:], '\'')
			if j < 0 {
				cur.WriteString(raw[i+1:])
				i = len(raw)
			} else {
				cur.WriteString(raw[i+1 : i+1+j])
				i += j + 1
			}
			has = true
		case '"':
			end := skipDQ(raw, i+1)
			var inner string
			if end-1 >= i+1 && end <= len(raw) && raw[end-1] == '"' {
				inner = raw[i+1 : end-1]
			} else { // unterminated: take the rest
				inner, end = raw[i+1:], len(raw)
			}
			cur.WriteString(sh.expandDQInner(inner))
			i = end - 1
			has = true
		case '\\':
			if i+1 < len(raw) {
				i++
				cur.WriteByte(raw[i])
				has = true
			}
		case '$':
			if i+1 < len(raw) && raw[i+1] == '\'' { // bash $'...'
				j := strings.IndexByte(raw[i+2:], '\'')
				if j >= 0 {
					cur.WriteString(unescapeC(raw[i+2 : i+2+j]))
					i += j + 2
					has = true
					continue
				}
			}
			addUnquoted(sh.dollar(raw, &i))
		case '`':
			j := strings.IndexByte(raw[i+1:], '`')
			if j < 0 {
				cur.WriteString(raw[i:])
				i = len(raw)
				continue
			}
			addUnquoted(sh.subst(raw[i+1 : i+1+j]))
			i += j + 1
		case '~':
			if i == 0 && (len(raw) == 1 || raw[1] == '/') {
				cur.WriteString("/home/artex")
			} else {
				cur.WriteByte(c)
			}
		case '*', '?', '[':
			cur.WriteByte(c)
			glob = true
		default:
			cur.WriteByte(c)
		}
	}
	push()
	return fields
}

// expandDQInner handles the inside of "...": $ expansions, `cmd`, and the
// backslash escapes that are special inside double quotes.
func (sh *shell) expandDQInner(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0:
			i++
			if s[i] != '\n' {
				out.WriteByte(s[i])
			}
		case c == '$':
			out.WriteString(sh.dollar(s, &i))
		case c == '`':
			j := strings.IndexByte(s[i+1:], '`')
			if j < 0 {
				out.WriteString(s[i:])
				return out.String()
			}
			out.WriteString(sh.subst(s[i+1 : i+1+j]))
			i += j + 1
		default:
			out.WriteByte(c)
		}
		if out.Len() > maxVar {
			break
		}
	}
	return out.String()
}

// dollar expands the $-construct starting at s[*i]; on return *i is the
// index of its last byte.
func (sh *shell) dollar(s string, i *int) string {
	p := *i
	if p+1 >= len(s) {
		return "$"
	}
	c := s[p+1]
	switch {
	case c == '(':
		if p+2 < len(s) && s[p+2] == '(' {
			if j := strings.Index(s[p+3:], "))"); j >= 0 {
				*i = p + 3 + j + 1
				return strconv.FormatInt(sh.arith(s[p+3:p+3+j]), 10)
			}
		}
		end := skipParen(s, p+1)
		inner := ""
		if end-1 > p+2 {
			inner = s[p+2 : end-1]
		}
		*i = end - 1
		return sh.subst(inner)
	case c == '{':
		j := strings.IndexByte(s[p:], '}')
		if j < 0 {
			*i = len(s) - 1
			return ""
		}
		*i = p + j
		return sh.braceVar(s[p+2 : p+j])
	case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		j := p + 1
		for j < len(s) && (s[j] == '_' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9') {
			j++
		}
		*i = j - 1
		return sh.getVar(s[p+1 : j])
	case strings.IndexByte("?$!#@*-0123456789", c) >= 0:
		*i = p + 1
		return sh.getVar(string(c))
	}
	return "$"
}

func (sh *shell) braceVar(in string) string {
	if strings.HasPrefix(in, "#") && len(in) > 1 {
		return strconv.Itoa(len(sh.getVar(in[1:])))
	}
	n := 0
	for n < len(in) && (in[n] == '_' || in[n] >= 'a' && in[n] <= 'z' || in[n] >= 'A' && in[n] <= 'Z' || in[n] >= '0' && in[n] <= '9' || n == 0 && strings.IndexByte("?$!#@*-", in[n]) >= 0) {
		n++
	}
	name, op := in[:n], in[n:]
	v := sh.getVar(name)
	switch {
	case op == "":
		return v
	case strings.HasPrefix(op, ":-"):
		if v == "" {
			return sh.expandOne(op[2:])
		}
	case strings.HasPrefix(op, "-"):
		if _, set := sh.vars[name]; !set {
			if _, env := sh.h.getenv(name); !env {
				return sh.expandOne(op[1:])
			}
		}
	case strings.HasPrefix(op, ":="):
		if v == "" {
			v = sh.expandOne(op[2:])
			sh.setVar(name, v)
		}
	case strings.HasPrefix(op, ":+"):
		if v != "" {
			return sh.expandOne(op[2:])
		}
		return ""
	case strings.HasPrefix(op, "##"), strings.HasPrefix(op, "#"):
		pat := strings.TrimLeft(op, "#")
		pat = sh.expandOne(pat)
		return trimGlob(v, pat, true, strings.HasPrefix(op, "##"))
	case strings.HasPrefix(op, "%%"), strings.HasPrefix(op, "%"):
		pat := strings.TrimLeft(op, "%")
		pat = sh.expandOne(pat)
		return trimGlob(v, pat, false, strings.HasPrefix(op, "%%"))
	}
	return v
}

// trimGlob removes the shortest/longest prefix or suffix matching pat.
func trimGlob(v, pat string, prefix, longest bool) string {
	if prefix {
		if longest {
			for i := len(v); i >= 0; i-- {
				if m, _ := path.Match(pat, v[:i]); m {
					return v[i:]
				}
			}
		} else {
			for i := 0; i <= len(v); i++ {
				if m, _ := path.Match(pat, v[:i]); m {
					return v[i:]
				}
			}
		}
		return v
	}
	if longest {
		for i := 0; i <= len(v); i++ {
			if m, _ := path.Match(pat, v[i:]); m {
				return v[:i]
			}
		}
	} else {
		for i := len(v); i >= 0; i-- {
			if m, _ := path.Match(pat, v[i:]); m {
				return v[:i]
			}
		}
	}
	return v
}

// subst is $(...): interpret the inner script with captured stdout.
func (sh *shell) subst(inner string) string {
	if sh.depth >= maxCallDep {
		return ""
	}
	sh.depth++
	saved, cwd, st := sh.snapshot(), sh.cwd, sh.exited
	out := &buf{}
	errw := sh.errTop
	if errw == nil {
		errw = &buf{}
	}
	sh.runScript(inner, ioctx{in: &stream{}, out: out, err: errw})
	sh.vars, sh.cwd, sh.exited = saved, cwd, st
	sh.depth--
	return strings.TrimRight(out.String(), "\n")
}

func (sh *shell) glob(pat string) []string {
	dir, base := path.Split(pat)
	if strings.ContainsAny(dir, "*?[") {
		return nil
	}
	d := cleanPath(sh.cwd, dir)
	if dir == "" {
		d = sh.cwd
	}
	ents, err := sh.fs.list(d)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.name, ".") && !strings.HasPrefix(base, ".") {
			continue
		}
		if m, _ := path.Match(base, e.name); m {
			out = append(out, dir+e.name)
		}
	}
	sort.Strings(out)
	return out
}

// arith evaluates integer $(( )) expressions: + - * / % and parentheses.
func (sh *shell) arith(expr string) int64 {
	toks := []string{}
	for i := 0; i < len(expr); {
		c := expr[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case strings.IndexByte("+-*/%()", c) >= 0:
			toks = append(toks, string(c))
			i++
		default:
			j := i
			for j < len(expr) && strings.IndexByte(" \t+-*/%()", expr[j]) < 0 {
				j++
			}
			toks = append(toks, expr[i:j])
			i = j
		}
	}
	pos := 0
	var sum, term, factor func() int64
	factor = func() int64 {
		if pos >= len(toks) {
			return 0
		}
		t := toks[pos]
		pos++
		switch t {
		case "(":
			v := sum()
			if pos < len(toks) && toks[pos] == ")" {
				pos++
			}
			return v
		case "-":
			return -factor()
		case "+":
			return factor()
		}
		if n, err := strconv.ParseInt(t, 0, 64); err == nil {
			return n
		}
		n, _ := strconv.ParseInt(sh.getVar(strings.TrimPrefix(t, "$")), 10, 64)
		return n
	}
	term = func() int64 {
		v := factor()
		for pos < len(toks) && (toks[pos] == "*" || toks[pos] == "/" || toks[pos] == "%") {
			op := toks[pos]
			pos++
			r := factor()
			switch {
			case op == "*":
				v *= r
			case r == 0:
				return 0
			case op == "/":
				v /= r
			default:
				v %= r
			}
		}
		return v
	}
	sum = func() int64 {
		v := term()
		for pos < len(toks) && (toks[pos] == "+" || toks[pos] == "-") {
			op := toks[pos]
			pos++
			if op == "+" {
				v += term()
			} else {
				v -= term()
			}
		}
		return v
	}
	return sum()
}

// ---------- dispatch ----------

func (sh *shell) dispatch(argv []string, io ioctx) int {
	name := argv[0]
	if body, ok := sh.funcs[name]; ok {
		if sh.depth >= maxCallDep {
			return 1
		}
		sh.depth++
		st := sh.runCmd(body, io)
		sh.depth--
		return st
	}
	base := name
	if strings.Contains(name, "/") {
		p := cleanPath(sh.cwd, name)
		if strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, "/sbin/") { // Debian 12: merged /usr
			p = "/usr" + p
		}
		f, ok := sh.fs.stat(p)
		switch {
		case !ok && sh.fs.isDir(p):
			io.err.WriteString(sh.prefix() + name + ": Permission denied\n")
			return 126
		case !ok:
			io.err.WriteString(sh.prefix() + name + ": not found\n")
			return 127
		}
		b := path.Base(p)
		if sh.h.bins[b] == p {
			base = b // a binary that ships in the image
		} else if strings.HasPrefix(f.data, "\x7fELF") {
			return 0 // some other binary: pretend it ran quietly
		} else {
			// a script the visitor wrote: interpret it (still only emulated)
			return sh.nested(f.data, strings.HasPrefix(f.data, "#!/bin/bash") || strings.HasPrefix(f.data, "#!/usr/bin/env bash"), io)
		}
	}
	if fn, ok := commands[base]; ok {
		if _, inst := sh.h.bins[base]; inst || shellBuiltins[base] {
			return fn(sh, argv, io)
		}
	}
	if sh.bash {
		io.err.WriteString("bash: line 1: " + name + ": command not found\n")
	} else {
		io.err.WriteString(sh.prefix() + name + ": not found\n")
	}
	return 127
}

// nested interprets a script in a child shell sharing the filesystem.
func (sh *shell) nested(script string, bash bool, io ioctx) int {
	if sh.depth >= maxCallDep {
		return 1
	}
	sh.depth++
	child := &shell{h: sh.h, fs: sh.fs, vars: sh.snapshot(), funcs: map[string]cmdNode{}, cwd: sh.cwd, bash: bash,
		errTop: io.err, steps: sh.steps, depth: sh.depth, pid: sh.pid + 1 + randInt(30), slept: sh.slept, deadline: sh.deadline}
	child.runScript(script, io)
	sh.steps, sh.slept = child.steps, child.slept
	sh.depth--
	return child.status
}

func unescapeC(s string) string {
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
		case '0':
			out.WriteByte(0)
		case 'e':
			out.WriteByte(27)
		case 'a':
			out.WriteByte(7)
		case '\\':
			out.WriteByte('\\')
		case 'x':
			if i+2 < len(s) {
				if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					out.WriteByte(byte(n))
					i += 2
					continue
				}
			}
			out.WriteString(`\x`)
		default:
			out.WriteByte('\\')
			out.WriteByte(s[i])
		}
	}
	return out.String()
}
