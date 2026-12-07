package yolo

import (
	"container/list"
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"
)

// ErrSize is why an upload is not taken
var ErrSize = errors.New("the file is larger than this server allows (yolo.max_size)")

// Receive reads an upload from src, as the name of its directory says it is taken, until
// ctx ends
func (t *Transfer) Receive(ctx context.Context, src io.Reader) io.Reader {
	return &receiver{t: t, ctx: ctx, src: src}
}

type receiver struct {
	t     *Transfer
	ctx   context.Context
	src   io.Reader
	pacer pacer
}

func (r *receiver) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, context.Cause(r.ctx)
	}
	f, off, n := r.t.File, r.pacer.bytes, int64(len(p))
	if stop := max(f.Stall, f.Cut); stop > 0 {
		if off >= stop {
			return 0, r.t.stop(r.ctx)
		}
		n = min(n, stop-off)
	}
	n = min(n, r.t.Limits.MaxSize-off+1) // a byte too many tells
	if f.Rate > 0 {
		var err error
		if n, err = r.pacer.wait(r.ctx, f.Rate, n); err != nil {
			return 0, err
		}
	}
	k, err := r.src.Read(p[:n])
	if f.BadSum && off == 0 && k > 0 {
		p[0] ^= 0xff
	}
	r.pacer.bytes += int64(k)
	r.t.bytes.Add(int64(k))
	if r.pacer.bytes > r.t.Limits.MaxSize {
		return 0, ErrSize
	}
	return k, err
}

// Upload is what is remembered of an upload, or a directory of them
type Upload struct {
	Dir     bool
	Size    int64
	Adler32 uint32
	ModTime time.Time
}

// Uploads remembers uploads, by their paths, as much as maxMemory lets it: then it
// forgets the oldest
type Uploads struct {
	mu     sync.Mutex
	byPath map[string]*list.Element // of *remembered
	order  list.List                // the oldest first
	memory int
}

type remembered struct {
	path string
	Upload
}

// cost is about how much memory it takes
func (r *remembered) cost() int { return len(r.path) + 300 }

// maxMemory bounds the memory of Uploads (a variable for tests): about 150,000 uploads
var maxMemory = 64 << 20

// Get returns the upload, or directory, at p
func (u *Uploads) Get(p string) (Upload, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.get(p)
}

func (u *Uploads) get(p string) (Upload, bool) {
	if e, ok := u.byPath[p]; ok {
		return e.Value.(*remembered).Upload, true
	}
	return Upload{}, false
}

// Add remembers up, at p, and the directories that it is in, below root. What is there
// already it replaces, if it may and neither is a directory, or returns fs.ErrExist.
func (u *Uploads) Add(root, p string, up Upload, replace bool) (replaced bool, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if replaced, err = u.mayAdd(p, up, replace); err == nil {
		u.add(root, p, up)
	}
	return replaced, err
}

func (u *Uploads) mayAdd(p string, up Upload, replace bool) (replaced bool, err error) {
	old, exists := u.get(p)
	if exists && (!replace || old.Dir || up.Dir) {
		return false, fs.ErrExist
	}
	return exists, nil
}

func (u *Uploads) add(root, p string, up Upload) {
	for dir := path.Dir(p); strings.HasPrefix(dir, root+"/"); dir = path.Dir(dir) {
		if _, ok := u.byPath[dir]; ok {
			break
		}
		u.put(dir, Upload{Dir: true, ModTime: up.ModTime})
	}
	u.put(p, up)
}

func (u *Uploads) put(p string, up Upload) {
	u.drop(p)
	r := &remembered{p, up}
	if u.byPath == nil {
		u.byPath = make(map[string]*list.Element)
	}
	u.byPath[p] = u.order.PushBack(r)
	for u.memory += r.cost(); u.memory > maxMemory; {
		u.drop(u.order.Front().Value.(*remembered).path)
	}
}

func (u *Uploads) drop(p string) {
	if e, ok := u.byPath[p]; ok {
		u.memory -= e.Value.(*remembered).cost()
		u.order.Remove(e)
		delete(u.byPath, p)
	}
}

// Remove forgets what is at p, and in it
func (u *Uploads) Remove(p string) (existed bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	old, existed := u.get(p)
	if old.Dir {
		for in := range u.byPath {
			if strings.HasPrefix(in, p+"/") {
				u.drop(in)
			}
		}
	}
	u.drop(p)
	return existed
}

// Rename remembers the upload at from as at to, where it may replace another (see Add),
// or returns fs.ErrNotExist
func (u *Uploads) Rename(from, root, to string, replace bool) (replaced bool, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	up, ok := u.get(from)
	if !ok {
		return false, fs.ErrNotExist
	}
	if replaced, err = u.mayAdd(to, up, replace); err == nil {
		u.drop(from)
		u.add(root, to, up)
	}
	return replaced, err
}
