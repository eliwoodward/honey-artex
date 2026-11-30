package main

// An in-memory pretend filesystem: a read-only base image (the fake ARTEX
// container) plus a per-visitor overlay of files the visitor "created".
// Nothing here touches the real disk.

import (
	"errors"
	"path"
	"sort"
	"strings"
	"time"
)

var (
	errNotFound = errors.New("No such file or directory")
	errIsDir    = errors.New("Is a directory")
	errNotDir   = errors.New("Not a directory")
	errPerm     = errors.New("Permission denied")
	errNoSpace  = errors.New("No space left on device")
	errExists   = errors.New("File exists")
)

const (
	ovMaxFiles    = 300
	ovMaxFileSize = 256 << 10
	ovMaxTotal    = 1 << 20
)

type vfile struct {
	data  string
	mtime time.Time
	mode  string // ls -l mode string, e.g. -rw-r--r--
	owner string
}

// baseFS is the shared, immutable container image.
type baseFS struct {
	files map[string]*vfile
	dirs  map[string]bool
	deny  map[string]bool // unreadable for the artex user
}

// overlay holds one visitor's changes on top of the base image.
type overlay struct {
	base  *baseFS
	files map[string]*vfile
	dirs  map[string]bool
	gone  map[string]bool
	total int
}

func newOverlay(b *baseFS) *overlay {
	return &overlay{base: b, files: map[string]*vfile{}, dirs: map[string]bool{}, gone: map[string]bool{}}
}

// writable reports whether the artex user (uid 1000) could write under p.
func writable(p string) bool {
	for _, root := range []string{"/tmp", "/var/tmp", "/dev/shm", "/home/artex", "/opt/artex/data"} {
		if p == root || strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	return p == "/dev/null"
}

func cleanPath(cwd, p string) string {
	if p == "" {
		return cwd
	}
	if strings.HasPrefix(p, "~") {
		p = "/home/artex" + p[1:]
	}
	if !strings.HasPrefix(p, "/") {
		p = cwd + "/" + p
	}
	return path.Clean(p)
}

func (o *overlay) denied(p string) bool {
	for d := range o.base.deny {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

func (o *overlay) isGone(p string) bool {
	for q := p; q != "/" && q != "."; q = path.Dir(q) {
		if o.gone[q] {
			return true
		}
	}
	return false
}

func (o *overlay) isDir(p string) bool {
	if p == "/" {
		return true
	}
	if o.isGone(p) && !o.dirs[p] {
		return false
	}
	if o.dirs[p] || o.base.dirs[p] {
		return true
	}
	pre := p + "/"
	for f := range o.files {
		if strings.HasPrefix(f, pre) {
			return true
		}
	}
	return false
}

func (o *overlay) stat(p string) (*vfile, bool) {
	if f, ok := o.files[p]; ok {
		return f, true
	}
	if o.isGone(p) {
		return nil, false
	}
	f, ok := o.base.files[p]
	return f, ok
}

func (o *overlay) exists(p string) bool {
	_, ok := o.stat(p)
	return ok || o.isDir(p)
}

func (o *overlay) read(p string) (string, error) {
	if o.denied(p) {
		return "", errPerm
	}
	if f, ok := o.stat(p); ok {
		return f.data, nil
	}
	if o.isDir(p) {
		return "", errIsDir
	}
	return "", errNotFound
}

func (o *overlay) write(p, data string, appendMode bool) error {
	if p == "/dev/null" {
		return nil
	}
	if o.isDir(p) {
		return errIsDir
	}
	if !o.isDir(path.Dir(p)) {
		return errNotFound
	}
	if !writable(p) {
		return errPerm
	}
	prev := ""
	if old, ok := o.stat(p); ok {
		prev = old.data
	}
	if appendMode {
		data = prev + data
	}
	if len(data) > ovMaxFileSize {
		data = data[:ovMaxFileSize]
	}
	if _, had := o.files[p]; !had && len(o.files) >= ovMaxFiles {
		return errNoSpace
	}
	if o.total+len(data)-len(prev) > ovMaxTotal {
		return errNoSpace
	}
	o.total += len(data) - len(prev)
	o.files[p] = &vfile{data: data, mtime: time.Now(), mode: "-rw-r--r--", owner: "artex"}
	delete(o.gone, p)
	return nil
}

func (o *overlay) mkdir(p string, parents bool) error {
	if o.isDir(p) {
		if parents {
			return nil
		}
		return errExists
	}
	if _, ok := o.stat(p); ok {
		return errExists
	}
	if !writable(p) {
		return errPerm
	}
	if !o.isDir(path.Dir(p)) {
		if !parents {
			return errNotFound
		}
		if err := o.mkdir(path.Dir(p), true); err != nil {
			return err
		}
	}
	if len(o.dirs) >= ovMaxFiles {
		return errNoSpace
	}
	o.dirs[p] = true
	delete(o.gone, p)
	return nil
}

func (o *overlay) remove(p string, recursive bool) error {
	if !o.exists(p) {
		return errNotFound
	}
	if !writable(p) {
		return errPerm
	}
	if o.isDir(p) {
		if !recursive {
			return errIsDir
		}
		pre := p + "/"
		for f, v := range o.files {
			if strings.HasPrefix(f, pre) {
				o.total -= len(v.data)
				delete(o.files, f)
			}
		}
		for d := range o.dirs {
			if d == p || strings.HasPrefix(d, pre) {
				delete(o.dirs, d)
			}
		}
	} else if v, ok := o.files[p]; ok {
		o.total -= len(v.data)
		delete(o.files, p)
	}
	o.gone[p] = true
	return nil
}

type dirEntry struct {
	name string
	dir  bool
	f    *vfile
}

// list returns the entries directly under dir, sorted by name.
func (o *overlay) list(dir string) ([]dirEntry, error) {
	if o.denied(dir) {
		return nil, errPerm
	}
	if !o.isDir(dir) {
		if _, ok := o.stat(dir); ok {
			return nil, errNotDir
		}
		return nil, errNotFound
	}
	pre := dir + "/"
	if dir == "/" {
		pre = "/"
	}
	seen := map[string]dirEntry{}
	addDir := func(p string) {
		if !strings.HasPrefix(p, pre) || p == dir || o.isGone(p) && !o.dirs[p] {
			return
		}
		name := strings.SplitN(p[len(pre):], "/", 2)[0]
		if name != "" {
			seen[name] = dirEntry{name: name, dir: true}
		}
	}
	addFile := func(p string, f *vfile) {
		if !strings.HasPrefix(p, pre) {
			return
		}
		rest := p[len(pre):]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			seen[rest[:i]] = dirEntry{name: rest[:i], dir: true}
			return
		}
		if _, ok := seen[rest]; !ok {
			seen[rest] = dirEntry{name: rest, f: f}
		}
	}
	for d := range o.base.dirs {
		addDir(d)
	}
	for d := range o.dirs {
		addDir(d)
	}
	for p, f := range o.files {
		addFile(p, f)
	}
	for p, f := range o.base.files {
		if _, over := o.files[p]; !over && !o.isGone(p) {
			addFile(p, f)
		}
	}
	out := make([]dirEntry, 0, len(seen))
	for _, e := range seen {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}

// walk visits every file and directory under root (depth-first, sorted).
func (o *overlay) walk(root string, maxDepth int, fn func(p string, isDir bool, depth int)) {
	var rec func(p string, depth int)
	rec = func(p string, depth int) {
		ents, err := o.list(p)
		if err != nil {
			return
		}
		for _, e := range ents {
			child := path.Join(p, e.name)
			fn(child, e.dir, depth)
			if e.dir && (maxDepth < 0 || depth < maxDepth) {
				rec(child, depth+1)
			}
		}
	}
	if o.isDir(root) {
		fn(root, true, 0)
		rec(root, 1)
	} else if _, ok := o.stat(root); ok {
		fn(root, false, 0)
	}
}
