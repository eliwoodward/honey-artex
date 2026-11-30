package main

// Lexer and parser for a POSIX-ish shell subset. The result is a tree that
// shell_exec.go *interprets* with string functions. Nothing is ever handed
// to the operating system: there is no os/exec, no syscall and no eval of
// attacker input anywhere in this program.

import (
	"errors"
	"strings"
)

type tkind int

const (
	tkWord tkind = iota
	tkOp         // ; & && || | ( ) ;;
	tkNL
	tkRedir
	tkEOF
)

type token struct {
	kind    tkind
	val     string // word: raw text with quotes; op/redir: operator
	fd      int    // redir: source fd (-1 = default)
	here    string // redir "<<": heredoc body
	hereRaw bool   // heredoc delimiter was quoted: no expansion
}

const (
	maxScript = 64 << 10
	maxTokens = 20000
	maxDepth  = 48
)

var errSyntax = errors.New("syntax error")

func isMeta(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == ';' || c == '&' || c == '|' || c == '(' || c == ')' || c == '<' || c == '>'
}

func lex(s string) ([]token, error) {
	if len(s) > maxScript {
		s = s[:maxScript]
	}
	var toks []token
	var pending []int // indexes of "<<" tokens waiting for their body
	i := 0
	for i < len(s) {
		if len(toks) > maxTokens {
			return toks, nil
		}
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '\\' && i+1 < len(s) && s[i+1] == '\n':
			i += 2
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '\n':
			toks = append(toks, token{kind: tkNL})
			i++
			for _, pi := range pending {
				body, n := readHeredoc(s[i:], toks[pi].val)
				toks[pi].here = body
				toks[pi].val = "<<"
				i += n
			}
			pending = nil
		case c == ';':
			if strings.HasPrefix(s[i:], ";;") {
				toks = append(toks, token{kind: tkOp, val: ";;"})
				i += 2
			} else {
				toks = append(toks, token{kind: tkOp, val: ";"})
				i++
			}
		case c == '&':
			switch {
			case strings.HasPrefix(s[i:], "&&"):
				toks = append(toks, token{kind: tkOp, val: "&&"})
				i += 2
			case strings.HasPrefix(s[i:], "&>>"):
				toks = append(toks, token{kind: tkRedir, val: "&>>", fd: -1})
				i += 3
			case strings.HasPrefix(s[i:], "&>"):
				toks = append(toks, token{kind: tkRedir, val: "&>", fd: -1})
				i += 2
			default:
				toks = append(toks, token{kind: tkOp, val: "&"})
				i++
			}
		case c == '|':
			if strings.HasPrefix(s[i:], "||") {
				toks = append(toks, token{kind: tkOp, val: "||"})
				i += 2
			} else {
				if strings.HasPrefix(s[i:], "|&") {
					i++
				}
				toks = append(toks, token{kind: tkOp, val: "|"})
				i++
			}
		case c == '(' || c == ')':
			toks = append(toks, token{kind: tkOp, val: string(c)})
			i++
		case c == '<' || c == '>' || (c >= '0' && c <= '9' && i+1 < len(s) && (s[i+1] == '<' || s[i+1] == '>') && (i == 0 || isMeta(s[i-1]))):
			fd := -1
			if c >= '0' && c <= '9' {
				fd = int(c - '0')
				i++
			}
			op := ""
			for _, cand := range []string{"<<-", "<<<", "<<", ">>", ">&", "<&", ">|", "<>", ">", "<"} {
				if strings.HasPrefix(s[i:], cand) {
					op = cand
					break
				}
			}
			i += len(op)
			t := token{kind: tkRedir, val: op, fd: fd}
			if op == "<<" || op == "<<-" {
				for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
					i++
				}
				w, n := readWord(s[i:])
				i += n
				delim := w
				if strings.ContainsAny(w, `'"\`) {
					t.hereRaw = true
					delim = strings.NewReplacer(`'`, "", `"`, "", `\`, "").Replace(w)
				}
				t.val = delim // replaced by "<<" once the body is read
				toks = append(toks, t)
				pending = append(pending, len(toks)-1)
				continue
			}
			toks = append(toks, t)
		default:
			w, n := readWord(s[i:])
			if n == 0 {
				i++
				continue
			}
			toks = append(toks, token{kind: tkWord, val: w})
			i += n
		}
	}
	for _, pi := range pending { // heredoc with no body before EOF
		toks[pi].val = "<<"
	}
	toks = append(toks, token{kind: tkEOF})
	return toks, nil
}

// readWord returns one raw word (quotes and expansions kept verbatim).
func readWord(s string) (string, int) {
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case isMeta(c):
			return s[:i], i
		case c == '\\':
			i += 2
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return s, len(s)
			}
			i += j + 2
		case c == '"':
			i = skipDQ(s, i+1)
		case c == '`':
			j := strings.IndexByte(s[i+1:], '`')
			if j < 0 {
				return s, len(s)
			}
			i += j + 2
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			i = skipParen(s, i+1)
		case c == '$' && i+1 < len(s) && s[i+1] == '{':
			j := strings.IndexByte(s[i:], '}')
			if j < 0 {
				return s, len(s)
			}
			i += j + 1
		default:
			i++
		}
	}
	if i > len(s) {
		i = len(s)
	}
	return s[:i], i
}

// skipDQ returns the index just past the closing double quote.
func skipDQ(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case '\\':
			i += 2
			continue
		case '"':
			return i + 1
		case '$':
			if i+1 < len(s) && s[i+1] == '(' {
				i = skipParen(s, i+1)
				continue
			}
		}
		i++
	}
	return len(s)
}

// skipParen: s[i] == '(' ; returns index just past the matching ')'.
func skipParen(s string, i int) int {
	depth := 0
	for i < len(s) {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i + 1
			}
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return len(s)
			}
			i += j + 1
		case '"':
			i = skipDQ(s, i+1) - 1
		case '\\':
			i++
		}
		i++
	}
	return len(s)
}

func readHeredoc(s, delim string) (string, int) {
	var body strings.Builder
	i := 0
	for i < len(s) {
		j := strings.IndexByte(s[i:], '\n')
		line, next := s[i:], len(s)
		if j >= 0 {
			line, next = s[i:i+j], i+j+1
		}
		if strings.TrimLeft(line, "\t") == delim {
			return body.String(), next
		}
		body.WriteString(line + "\n")
		i = next
	}
	return body.String(), len(s)
}

// ---------- AST ----------

type redir struct {
	fd      int
	op      string
	target  string // raw word
	here    string
	hereRaw bool
}

type cmdNode interface{}

type simpleCmd struct {
	assigns []string
	words   []string
	redirs  []redir
}

type groupCmd struct {
	body     *listNode
	subshell bool
	redirs   []redir
}

type forCmd struct {
	name   string
	items  []string
	hasIn  bool
	body   *listNode
	redirs []redir
}

type ifCmd struct {
	conds  []*listNode
	bodies []*listNode
	els    *listNode
	redirs []redir
}

type whileCmd struct {
	cond   *listNode
	body   *listNode
	until  bool
	redirs []redir
}

type caseCmd struct {
	word     string
	patterns [][]string
	bodies   []*listNode
	redirs   []redir
}

type funcDef struct {
	name string
	body cmdNode
}

type pipeline struct {
	cmds []cmdNode
	neg  bool
}

type andOr struct {
	pipes []*pipeline
	ops   []string // between pipes: && or ||
}

type listNode struct {
	items []*andOr
}

type parser struct {
	toks  []token
	pos   int
	depth int
}

func parseScript(s string) (*listNode, error) {
	toks, err := lex(s)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	l := p.list(func(t token) bool { return false })
	if p.peek().kind != tkEOF {
		return l, errSyntax
	}
	return l, nil
}

func (p *parser) peek() token { return p.toks[p.pos] }

func (p *parser) next() token {
	t := p.toks[p.pos]
	if t.kind != tkEOF {
		p.pos++
	}
	return t
}

func (p *parser) isWord(w string) bool {
	t := p.peek()
	return t.kind == tkWord && t.val == w
}

func (p *parser) isOp(o string) bool {
	t := p.peek()
	return t.kind == tkOp && t.val == o
}

func (p *parser) skipNL() {
	for p.peek().kind == tkNL || p.isOp(";") {
		p.next()
	}
}

func stopAt(words ...string) func(token) bool {
	return func(t token) bool {
		if t.kind == tkWord {
			for _, w := range words {
				if t.val == w {
					return true
				}
			}
		}
		if t.kind == tkOp && (t.val == ")" || t.val == ";;") {
			for _, w := range words {
				if w == t.val {
					return true
				}
			}
		}
		return false
	}
}

func (p *parser) list(stop func(token) bool) *listNode {
	l := &listNode{}
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxDepth {
		for p.peek().kind != tkEOF {
			p.next()
		}
		return l
	}
	for {
		p.skipNL()
		t := p.peek()
		if t.kind == tkEOF || stop(t) {
			return l
		}
		if t.kind == tkOp && (t.val == ")" || t.val == ";;") {
			return l // unbalanced: let the caller deal with it
		}
		start := p.pos
		ao := p.andOr()
		if ao != nil {
			l.items = append(l.items, ao)
		}
		if p.isOp("&") || p.isOp(";") || p.peek().kind == tkNL {
			p.next()
		}
		if p.pos == start { // no progress: skip the offending token
			p.next()
		}
	}
}

func (p *parser) andOr() *andOr {
	ao := &andOr{}
	pl := p.pipeline()
	if pl == nil {
		return nil
	}
	ao.pipes = append(ao.pipes, pl)
	for p.isOp("&&") || p.isOp("||") {
		op := p.next().val
		for p.peek().kind == tkNL {
			p.next()
		}
		nx := p.pipeline()
		if nx == nil {
			break
		}
		ao.ops = append(ao.ops, op)
		ao.pipes = append(ao.pipes, nx)
	}
	return ao
}

func (p *parser) pipeline() *pipeline {
	pl := &pipeline{}
	if p.isWord("!") {
		p.next()
		pl.neg = true
	}
	c := p.command()
	if c == nil {
		return nil
	}
	pl.cmds = append(pl.cmds, c)
	for p.isOp("|") {
		p.next()
		for p.peek().kind == tkNL {
			p.next()
		}
		c := p.command()
		if c == nil {
			break
		}
		pl.cmds = append(pl.cmds, c)
	}
	return pl
}

func (p *parser) redirs() []redir {
	var rs []redir
	for p.peek().kind == tkRedir {
		t := p.next()
		r := redir{fd: t.fd, op: t.val, here: t.here, hereRaw: t.hereRaw}
		if t.val != "<<" && p.peek().kind == tkWord {
			r.target = p.next().val
		}
		rs = append(rs, r)
	}
	return rs
}

func (p *parser) command() cmdNode {
	t := p.peek()
	if t.kind == tkOp && t.val == "(" {
		p.next()
		body := p.list(stopAt(")"))
		if p.isOp(")") {
			p.next()
		}
		return &groupCmd{body: body, subshell: true, redirs: p.redirs()}
	}
	if t.kind == tkWord {
		switch t.val {
		case "{":
			p.next()
			body := p.list(stopAt("}"))
			if p.isWord("}") {
				p.next()
			}
			return &groupCmd{body: body, redirs: p.redirs()}
		case "for":
			return p.forCmd()
		case "if":
			return p.ifCmd()
		case "while", "until":
			p.next()
			cond := p.list(stopAt("do"))
			if p.isWord("do") {
				p.next()
			}
			body := p.list(stopAt("done"))
			if p.isWord("done") {
				p.next()
			}
			return &whileCmd{cond: cond, body: body, until: t.val == "until", redirs: p.redirs()}
		case "case":
			return p.caseCmd()
		case "function":
			p.next()
			name := p.next().val
			if p.isOp("(") {
				p.next()
				if p.isOp(")") {
					p.next()
				}
			}
			p.skipNL()
			return &funcDef{name: name, body: p.command()}
		}
		// name() { ...; }
		if p.pos+2 < len(p.toks) && p.toks[p.pos+1].kind == tkOp && p.toks[p.pos+1].val == "(" &&
			p.toks[p.pos+2].kind == tkOp && p.toks[p.pos+2].val == ")" {
			name := p.next().val
			p.next()
			p.next()
			p.skipNL()
			return &funcDef{name: name, body: p.command()}
		}
	}
	sc := &simpleCmd{}
	for {
		t := p.peek()
		switch t.kind {
		case tkWord:
			p.next()
			if len(sc.words) == 0 && isAssignment(t.val) {
				sc.assigns = append(sc.assigns, t.val)
			} else {
				sc.words = append(sc.words, t.val)
			}
		case tkRedir:
			sc.redirs = append(sc.redirs, p.redirs()...)
		default:
			if len(sc.words) == 0 && len(sc.assigns) == 0 && len(sc.redirs) == 0 {
				return nil
			}
			return sc
		}
	}
}

func isAssignment(w string) bool {
	i := strings.IndexByte(w, '=')
	if i <= 0 {
		return false
	}
	for j := 0; j < i; j++ {
		c := w[j]
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || j > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func (p *parser) forCmd() cmdNode {
	p.next() // for
	fc := &forCmd{name: p.next().val}
	for p.peek().kind == tkNL {
		p.next()
	}
	if p.isWord("in") {
		p.next()
		fc.hasIn = true
		for p.peek().kind == tkWord && !p.isWord("do") {
			fc.items = append(fc.items, p.next().val)
		}
	}
	p.skipNL()
	if p.isWord("do") {
		p.next()
	}
	fc.body = p.list(stopAt("done"))
	if p.isWord("done") {
		p.next()
	}
	fc.redirs = p.redirs()
	return fc
}

func (p *parser) ifCmd() cmdNode {
	p.next() // if
	ic := &ifCmd{}
	for {
		cond := p.list(stopAt("then"))
		if p.isWord("then") {
			p.next()
		}
		body := p.list(stopAt("elif", "else", "fi"))
		ic.conds = append(ic.conds, cond)
		ic.bodies = append(ic.bodies, body)
		if p.isWord("elif") {
			p.next()
			continue
		}
		break
	}
	if p.isWord("else") {
		p.next()
		ic.els = p.list(stopAt("fi"))
	}
	if p.isWord("fi") {
		p.next()
	}
	ic.redirs = p.redirs()
	return ic
}

func (p *parser) caseCmd() cmdNode {
	p.next() // case
	cc := &caseCmd{word: p.next().val}
	p.skipNL()
	if p.isWord("in") {
		p.next()
	}
	for {
		p.skipNL()
		if p.isWord("esac") || p.peek().kind == tkEOF {
			break
		}
		if p.isOp("(") {
			p.next()
		}
		var pats []string
		for p.peek().kind == tkWord {
			pats = append(pats, p.next().val)
			if p.isOp("|") {
				p.next()
			}
		}
		if p.isOp(")") {
			p.next()
		}
		body := p.list(stopAt(";;", "esac"))
		if p.isOp(";;") {
			p.next()
		}
		cc.patterns = append(cc.patterns, pats)
		cc.bodies = append(cc.bodies, body)
		if len(cc.bodies) > 64 {
			break
		}
	}
	if p.isWord("esac") {
		p.next()
	}
	cc.redirs = p.redirs()
	return cc
}
