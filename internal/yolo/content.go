package yolo

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// The content of a virtual file is made of blocks, which are the same random-looking
// bytes but for their first ones: the number of the block, then a hash of the file's
// label. So any range of it is made from nothing, data in the wrong place or of
// another file is not the right data, and its adler32 is computed from that of one
// block, without making the others (see Adler32).
//
// The content must never change: files are registered elsewhere with their checksums
// (TestContentNeverChanges).

const (
	blockSize  = 1 << 20
	headerSize = 16 // the block's number and the label's hash, 8 bytes each, big-endian
)

// body is a block; its header is never used. splitmix64, from its seed 0.
var body = sync.OnceValue(func() []byte {
	b := make([]byte, 0, blockSize)
	var state uint64
	for len(b) < blockSize {
		state += 0x9e3779b97f4a7c15
		z := state
		z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
		z = (z ^ z>>27) * 0x94d049bb133111eb
		b = binary.BigEndian.AppendUint64(b, z^z>>31)
	}
	return b
})

func (f *File) labelHash() uint64 {
	sum := sha256.Sum256([]byte(f.Label))
	return binary.BigEndian.Uint64(sum[:])
}

// fill writes the content of the file at off to p, as it should be
func (f *File) fill(p []byte, off int64) {
	var header [headerSize]byte
	binary.BigEndian.PutUint64(header[8:], f.labelHash())
	for len(p) > 0 {
		in := off % blockSize
		n := copy(p, body()[in:])
		if in < headerSize {
			binary.BigEndian.PutUint64(header[:], uint64(off/blockSize))
			copy(p[:n], header[in:])
		}
		p, off = p[n:], off+int64(n)
	}
}

// Adler32 is the checksum of the file's content, as it should be. It reads one block
// (and what the last one has): those of the others differ from it in a few bytes, of
// which it knows the places. It takes about 10 ms for 1 TB.
//
// An adler32 is two sums, modulo 65521: a, one plus all the bytes, and b, the sum of
// the values of a after each byte. So a byte v more, at the offset j of a block of n
// bytes, adds v to a and (n-j)v to b; and after a, b, a block of n bytes whose own sums are
// a2, b2 gives a+a2-1, b+b2+n(a-1).
func (f *File) Adler32() uint32 {
	const mod = 65521
	block := make([]byte, blockSize)
	f.fill(block, 0)
	sum := adler32.Checksum(block)
	a0, b0 := uint64(sum&0xffff), uint64(sum>>16)

	a, b := uint64(1), uint64(0)
	blocks := f.Size / blockSize
	for i := range uint64(blocks) {
		a2, b2 := a0, b0
		for rest, j := i, uint64(7); rest != 0; rest, j = rest>>8, j-1 {
			a2 += rest & 0xff
			b2 += (blockSize - j) * (rest & 0xff)
		}
		b = (b + b2 + blockSize*(a+mod-1)) % mod
		a = (a + a2 + mod - 1) % mod
	}
	if last := uint64(f.Size % blockSize); last > 0 {
		f.fill(block[:last], blocks*blockSize)
		sum := adler32.Checksum(block[:last])
		b = (b + uint64(sum>>16) + last*(a+mod-1)) % mod
		a = (a + uint64(sum&0xffff) + mod - 1) % mod
	}
	return uint32(b<<16 | a)
}

// AnnouncedAdler32 is the checksum that the server announces: Adler32, or a wrong one
// (BadSum)
func (f *File) AnnouncedAdler32() uint32 {
	sum := f.Adler32()
	if f.BadSum {
		sum ^= 1
	}
	return sum
}

// ModTime is when the file was last modified: never, but files with other labels are
// different, and so must be their ETags
func (f *File) ModTime() time.Time {
	return time.Date(2026, 12, 7, 0, 0, 0, int(f.labelHash()%1e9), time.UTC)
}

// Failure is the status that a request fails with, or 0; roll is a random number from
// 0 to 99
func (f *File) Failure(roll int) int {
	if roll < f.FailPercent {
		return f.Fail
	}
	return 0
}

// Why the data of a file stops before its end
var (
	ErrCut   = errors.New("cut, as its name asks")
	ErrStall = errors.New("stalled, as its name asks")
	ErrTime  = errors.New("the request took more than yolo.max_time")
)

// Transfer sends a file to the client of a request, or to another server, or receives
// one (Receive)
type Transfer struct {
	File   *File
	Limits Limits

	bytes   atomic.Int64
	stopped atomic.Pointer[error]
}

// Bytes is how many bytes were sent, or about to be, or received
func (t *Transfer) Bytes() int64 { return t.bytes.Load() }

// Stopped is why weed stopped before the file's end (ErrCut, ErrStall), or nil
func (t *Transfer) Stopped() error {
	if err := t.stopped.Load(); err != nil {
		return *err
	}
	return nil
}

// Reader reads the file as its name says it is sent, until ctx ends. It is an
// io.ReadSeekCloser.
func (t *Transfer) Reader(ctx context.Context) *Reader { return &Reader{t: t, ctx: ctx} }

// Reader is a Transfer's
type Reader struct {
	t          *Transfer
	ctx        context.Context
	off, start int64 // where it is, and where it started from
	pacer      pacer
}

func (r *Reader) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, context.Cause(r.ctx)
	}
	f := r.t.File
	n := min(int64(len(p)), f.Size-r.off)
	if n <= 0 {
		if len(p) == 0 {
			return 0, nil
		}
		return 0, io.EOF
	}
	if stop := max(f.Stall, f.Cut); r.start < stop && r.off <= stop {
		if r.off == stop {
			return 0, r.t.stop(r.ctx)
		}
		n = min(n, stop-r.off)
	}
	if f.Rate > 0 {
		var err error
		if n, err = r.pacer.wait(r.ctx, f.Rate, n); err != nil {
			return 0, err
		}
	}
	p = p[:n]
	f.fill(p, r.off)
	if i := f.Corrupt - r.off; f.Corrupt >= 0 && 0 <= i && i < n {
		p[i] ^= 0xff
	}
	r.off += n
	r.pacer.bytes += n
	r.t.bytes.Add(n)
	return int(n), nil
}

// stop ends the data, or waits for that
func (t *Transfer) stop(ctx context.Context) error {
	if t.File.Cut > 0 {
		t.stopped.Store(&ErrCut)
		return ErrCut
	}
	t.stopped.Store(&ErrStall)
	if err := Sleep(ctx, t.Limits.MaxSilence); err != nil {
		return err
	}
	return ErrStall
}

// pacer spreads bytes over time
type pacer struct {
	bytes int64 // so far
	began time.Time
}

// wait waits until the bytes so far are due, at so many a second, and returns how many
// of the next n to go on with: slow data trickles
func (p *pacer) wait(ctx context.Context, rate, n int64) (int64, error) {
	if p.began.IsZero() {
		p.began = time.Now()
	}
	due := p.began.Add(time.Duration(float64(p.bytes) / float64(rate) * float64(time.Second)))
	if wait := time.Until(due); wait > 2*time.Millisecond {
		if err := Sleep(ctx, wait); err != nil {
			return 0, err
		}
	}
	return min(n, max(rate/10, 1)), nil
}

// Seek implements io.Seeker
func (r *Reader) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		offset += r.off
	case io.SeekEnd:
		offset += r.t.File.Size
	}
	if offset < 0 {
		return 0, fmt.Errorf("seek to %d", offset)
	}
	r.off, r.start = offset, offset
	return offset, nil
}

// Close implements io.Closer
func (r *Reader) Close() error { return nil }

// Sleep waits for d, or until ctx ends, and returns why it did
func Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}
