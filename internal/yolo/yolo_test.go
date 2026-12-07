package yolo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"math"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

var limits = Limits{MaxSize: 1e12, MaxSilence: 10 * time.Minute, MaxTime: 24 * time.Hour}

func TestParse(t *testing.T) {
	for name, want := range map[string]File{
		"100gb":                  {Size: 100e9},
		"0b":                     {},
		"1TB":                    {Size: 1e12},
		"2.5GB":                  {Size: 25e8},
		"1.5kib":                 {Size: 1536},
		"4gib":                   {Size: 4 << 30},
		"100gb-latency20s":       {Size: 100e9, Latency: 20 * time.Second},
		"latency20s-100gb":       {Size: 100e9, Latency: 20 * time.Second},
		"bigfile100gblatency20s": {Size: 100e9, Latency: 20 * time.Second},
		"BigFile100GBLatency20s": {Size: 100e9, Latency: 20 * time.Second},
		"1mb-latency200ms":       {Size: 1e6, Latency: 200 * time.Millisecond},
		"1mb-latency1.5m":        {Size: 1e6, Latency: 90 * time.Second},
		"1gb-latency10m":         {Size: 1e9, Latency: 10 * time.Minute},
		"1gb-rate50mb":           {Size: 1e9, Rate: 50e6},
		"86400b-rate1b":          {Size: 86400, Rate: 1}, // 24 hours
		"20gb-stall10gb":         {Size: 20e9, Stall: 10e9},
		"20gb-cut10gb":           {Size: 20e9, Cut: 10e9},
		"2b-cut1b":               {Size: 2, Cut: 1},
		"20gb-corrupt10gb":       {Size: 20e9, Corrupt: 10e9},
		"1gb-badsum":             {Size: 1e9, BadSum: true},
		"1gb-fail503":            {Size: 1e9, Fail: 503, FailPercent: 100},
		"1gb-fail503p30":         {Size: 1e9, Fail: 503, FailPercent: 30},
		"fail404100gb":           {Size: 100e9, Fail: 404, FailPercent: 100},
		"1gb-retry30s":           {Size: 1e9, Fail: 429, FailPercent: 100, RetryAfter: 30 * time.Second},
		"1gb-retry30sp10":        {Size: 1e9, Fail: 429, FailPercent: 10, RetryAfter: 30 * time.Second},
		"1gb-fail503p30-retry5s": {Size: 1e9, Fail: 503, FailPercent: 30, RetryAfter: 5 * time.Second},
		"1gb_0001":               {Size: 1e9, Label: "_0001"},
		"1gb_5tb-Nonsense":       {Size: 1e9, Label: "_5tb-Nonsense"},
		"1gb.root":               {Size: 1e9, Label: ".root"},
		"1.5gb.root":             {Size: 15e8, Label: ".root"},
		"1gb-fail503.root":       {Size: 1e9, Fail: 503, FailPercent: 100, Label: ".root"},
		"1gb_run1.2":             {Size: 1e9, Label: "_run1.2"},
	} {
		if !strings.Contains(name, "corrupt") {
			want.Corrupt = -1
		}
		f, err := limits.Parse(name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if *f != want {
			t.Errorf("%s: %+v, want %+v", name, *f, want)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for name, want := range map[string]string{
		// Beyond the limits: never reduced to them
		"5tb":                       "5tb is more than the 1TB that this server allows (yolo.max_size)",
		"1000000000001b":            "yolo.max_size",
		"99999999999999999999999pb": "yolo.max_size",
		"1gb-latency3d":             "latency3d is more than the 10m0s that this server allows (yolo.max_silence)",
		"1gb-latency601s":           "yolo.max_silence",
		"1gb-latency9999999999999d": "yolo.max_silence",
		"1gb-retry1h":               "yolo.max_silence",
		"100gb-rate1kb":             "would take 3 years, more than the 24h0m0s that this server allows (yolo.max_time)",
		"1tb-rate1b":                "yolo.max_time",
		"86401b-rate1b":             "would take 24h0m1s",
		"86400b-rate1b-latency1ms":  "yolo.max_time",
		"86000b-rate1b-stall1b":     "yolo.max_time",
		// Nonsense
		"":                                 "no word",
		"-":                                "no word",
		"1gb-":                             "no word",
		"1gb--badsum":                      "no word",
		"_0001":                            "no word",
		"badsum":                           "no size",
		"latency20s":                       "no size",
		"1gb-latncy20s":                    `"latncy20s" is no word`,
		"hello":                            "is no word",
		"1gb/x":                            "is no word",
		"1gb é":                            "is no word",
		"1gb-2gb":                          "1gb and 2gb: a name has one at most",
		"1gb-badsum-badsum":                "at most",
		"1gb-fail503-fail404":              "at most",
		"100":                              "it needs a unit",
		"100g":                             "it needs a unit",
		"1.5b":                             "not a whole number of bytes",
		"1gb-latency":                      "it needs a time",
		"1gb-latency20":                    "it needs a unit",
		"1gb-latency20gb":                  "it needs a unit",
		"1gb-rate0mb":                      "no data would ever come",
		"1gb-rate50mbps":                   "is no word",
		"1gb-stall10gb":                    "stall10gb is not inside a file of 1gb",
		"1gb-stall1gb":                     "not inside",
		"1gb-cut0b":                        "not inside",
		"1gb-corrupt1gb":                   "not inside",
		"0b-corrupt0b":                     "not inside",
		"1gb-stall1mb-cut2mb":              "one or the other",
		"1gb-fail":                         "needs a status",
		"1gb-fail50":                       "needs a status",
		"1gb-fail200":                      "fail200 is not a failure",
		"1gb-fail302":                      "not a failure",
		"1gb-fail600":                      "not a failure",
		"1gb-fail503p150":                  "p150 is not a percentage",
		"1gb-fail503p0":                    "not a percentage",
		"1gb-fail503p99999999999":          "not a percentage",
		"1gb-fail503p":                     "is no word",
		"1gb-p30":                          "is no word",
		"1gb-retry0s":                      "a time after which",
		"1gb-fail503-retry30sp10":          "the percentage is that of fail",
		strings.Repeat("a", 256):           "longer than 255 bytes",
		"1gb_" + string(make([]byte, 255)): "longer than 255 bytes",
	} {
		f, err := limits.Parse(name)
		if err == nil {
			t.Errorf("%q is accepted: %+v", name, *f)
		} else if !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", name, err, want)
		}
	}
}

// FuzzParse checks that whatever its name, a file is within the limits
func FuzzParse(f *testing.F) {
	for _, s := range []string{"100gb-latency20s", "bigfile1.5tibrate1kb", "1gb-fail503p30-retry5s_0001.root", "2b-cut1b", "1mb-stall1kb", "9b-corrupt8b-badsum"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		v, err := limits.Parse(name)
		if err != nil {
			return
		}
		seconds := v.Latency.Seconds()
		if v.Rate > 0 {
			seconds += float64(v.Size) / float64(v.Rate)
		}
		if v.Size < 0 || v.Size > limits.MaxSize || v.Latency < 0 || v.Latency > limits.MaxSilence ||
			v.RetryAfter < 0 || v.RetryAfter > limits.MaxSilence || seconds > limits.MaxTime.Seconds() || v.Rate < 0 ||
			v.Stall < 0 || v.Cut < 0 || v.Corrupt < -1 || max(v.Stall, v.Cut, v.Corrupt) > 0 && max(v.Stall, v.Cut, v.Corrupt) >= v.Size ||
			v.Fail != 0 && (v.Fail < 400 || v.Fail > 599 || v.FailPercent < 1 || v.FailPercent > 100) || v.Fail == 0 && v.FailPercent != 0 {
			t.Fatalf("%q: %+v", name, *v)
		}
	})
}

func TestSize(t *testing.T) {
	for s, want := range map[string]int64{"1TB": 1e12, "1tb": 1e12, "1.5TiB": 3 << 39, "0b": 0, "999999PB": math.MaxInt64} {
		if n, err := ParseSize(s); err != nil || n != want {
			t.Errorf("%s: %d, %v", s, n, err)
		}
	}
	for _, s := range []string{"", "1", "TB", "1TBx", "-1TB", " 1TB"} {
		if n, err := ParseSize(s); err == nil {
			t.Errorf("%q is %d", s, n)
		}
	}
	for n, want := range map[int64]string{0: "0B", 1: "1B", 1500: "1500B", 1e12: "1TB", 25e8: "2500MB", 1 << 40: "1TiB", 3 << 39: "1536GiB"} {
		if got := FormatSize(n); got != want {
			t.Errorf("%d: %s, want %s", n, got, want)
		}
		if back, err := ParseSize(FormatSize(n)); err != nil || back != n {
			t.Errorf("%d: %s is %d, %v", n, FormatSize(n), back, err)
		}
	}
}

// content is the content of a file, as a Transfer sends it
func content(t *testing.T, f *File) []byte {
	t.Helper()
	b, err := io.ReadAll((&Transfer{File: f}).Reader(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The checksum computed is that of the content, around the edges of blocks and of the
// bytes of their numbers
func TestAdler32(t *testing.T) {
	sizes := []int64{0, 1, 7, 8, 15, 16, 17, blockSize - 1, blockSize, blockSize + 1, blockSize + 16, 3*blockSize + 12345}
	for _, label := range []string{"", "_0001", ".root"} {
		for _, size := range append(sizes, 257*blockSize+5) {
			if size > 256*blockSize && label != "_0001" {
				continue // once: it is long
			}
			f := &File{Size: size, Corrupt: -1, Label: label}
			h := adler32.New()
			if _, err := io.Copy(h, (&Transfer{File: f}).Reader(t.Context())); err != nil {
				t.Fatal(err)
			}
			if f.Adler32() != h.Sum32() {
				t.Errorf("%d bytes, label %q: %08x, want %08x", size, label, f.Adler32(), h.Sum32())
			}
		}
	}
}

// Block numbers of three bytes: past 65536 blocks, 64 GiB, which take a while to read
func TestAdler32Large(t *testing.T) {
	if os.Getenv("WEED_TEST_LARGE") == "" {
		t.Skip("reads 70 GB (WEED_TEST_LARGE=1)")
	}
	f := &File{Size: 70e9 + 1, Corrupt: -1}
	h, buf := adler32.New(), make([]byte, blockSize)
	for off := int64(0); off < f.Size; off += blockSize {
		n := min(blockSize, f.Size-off)
		f.fill(buf[:n], off)
		h.Write(buf[:n])
	}
	if f.Adler32() != h.Sum32() {
		t.Errorf("%08x, want %08x", f.Adler32(), h.Sum32())
	}
}

// Files are registered elsewhere, with their checksums: if this fails, the change that
// made it fail is wrong, not the test
func TestContentNeverChanges(t *testing.T) {
	for name, want := range map[string]string{
		"0b": "00000001", "1mb": "6fbcd227", "100gb": "7823849c", "1tb": "a1e3bb75", "100gb_0001": "1be23639", "100gb-latency20s": "7823849c",
	} {
		f, err := limits.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%08x", f.Adler32()); got != want {
			t.Errorf("%s: adler32 %s, want %s", name, got, want)
		}
	}
}

func TestContent(t *testing.T) {
	const size = 2*blockSize + 100
	whole := content(t, &File{Size: size, Corrupt: -1})
	if len(whole) != size {
		t.Fatalf("%d bytes", len(whole))
	}
	// Any range is that of the whole
	for _, off := range []int64{0, 1, 15, 16, blockSize - 1, blockSize, blockSize + 3, size - 1} {
		for _, n := range []int64{1, 5, 16, 17, 4096, blockSize, blockSize + 20} {
			n = min(n, size-off)
			p := make([]byte, n)
			(&File{Size: size}).fill(p, off)
			if !bytes.Equal(p, whole[off:off+n]) {
				t.Errorf("%d bytes at %d differ", n, off)
			}
		}
	}
	// The words that do not change the content do not; another label does, in every block
	if f, _ := limits.Parse("2097252b-rate100gb-badsum-fail503p1"); !bytes.Equal(content(t, f), whole) {
		t.Error("words changed the content")
	}
	if other := content(t, &File{Size: size, Corrupt: -1, Label: "_1"}); bytes.Equal(other[:16], whole[:16]) ||
		bytes.Equal(other[blockSize:][:16], whole[blockSize:][:16]) || !bytes.Equal(other[16:blockSize], whole[16:blockSize]) {
		t.Error("the label did not change the content as it should")
	}
	if bytes.Equal(whole[:blockSize], whole[blockSize:2*blockSize]) {
		t.Error("two blocks are the same")
	}
	// One wrong byte, and the checksum is still the right one
	f := &File{Size: size, Corrupt: blockSize + 7}
	got := content(t, f)
	if got[f.Corrupt] == whole[f.Corrupt] {
		t.Error("the byte is right")
	}
	got[f.Corrupt] = whole[f.Corrupt]
	if !bytes.Equal(got, whole) || f.AnnouncedAdler32() != adler32.Checksum(whole) {
		t.Error("more than a byte is wrong, or the checksum is")
	}
	if f := (&File{Size: size, BadSum: true}); f.AnnouncedAdler32() == f.Adler32() {
		t.Error("badsum announces the right checksum")
	}
}

func TestReader(t *testing.T) {
	const size = 2*blockSize + 100
	f := &File{Size: size, Corrupt: -1}
	want := content(t, f)
	if err := iotest.TestReader((&Transfer{File: f}).Reader(t.Context()), want); err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	gone := errors.New("gone")
	cancel(gone)
	if _, err := (&Transfer{File: f}).Reader(ctx).Read(make([]byte, 1)); err != gone {
		t.Errorf("once its request ended: %v", err)
	}
}

// The data stops where the name says, but for who resumes there
func TestStop(t *testing.T) {
	for _, f := range []*File{{Size: 1000, Cut: 300, Corrupt: -1}, {Size: 1000, Stall: 300, Corrupt: -1}} {
		want, l := ErrCut, Limits{MaxSilence: 50 * time.Millisecond}
		if f.Stall > 0 {
			want = ErrStall
		}
		for _, tc := range []struct {
			from, length, got int64
			err               error
		}{
			{0, 1000, 300, want}, {299, 701, 1, want}, {0, 300, 300, nil}, {100, 100, 100, nil},
			{300, 700, 700, nil}, {301, 699, 699, nil},
		} {
			tr := &Transfer{File: f, Limits: l}
			r := tr.Reader(t.Context())
			r.Seek(tc.from, io.SeekStart)
			began := time.Now()
			n, err := io.CopyN(io.Discard, r, tc.length)
			took := time.Since(began)
			if n != tc.got || !errors.Is(err, tc.err) || !errors.Is(tr.Stopped(), tc.err) || tr.Bytes() != tc.got {
				t.Errorf("%+v from %d: %d bytes, %v; stopped %v, sent %d", *f, tc.from, n, err, tr.Stopped(), tr.Bytes())
			}
			if waits := tc.err == ErrStall; waits != (took >= l.MaxSilence) {
				t.Errorf("%+v from %d: took %v", *f, tc.from, took)
			}
		}
	}

	// A stall ends with its request
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	tr := &Transfer{File: &File{Size: 10, Stall: 5}, Limits: limits}
	if n, err := io.Copy(io.Discard, tr.Reader(ctx)); n != 5 || !errors.Is(err, context.DeadlineExceeded) || tr.Stopped() != ErrStall {
		t.Errorf("%d bytes, %v, %v", n, err, tr.Stopped())
	}
}

func TestRate(t *testing.T) {
	for _, f := range []*File{{Size: 50, Rate: 100}, {Size: 5e6, Rate: 10e6}} {
		f.Corrupt = -1
		began := time.Now()
		n, err := io.Copy(io.Discard, (&Transfer{File: f}).Reader(t.Context()))
		// The last bytes, a tenth of a second's, are not waited for
		if took := time.Since(began); n != f.Size || err != nil || took < 350*time.Millisecond || took > 2*time.Second {
			t.Errorf("%d bytes at %d a second: %d in %v, %v", f.Size, f.Rate, n, took, err)
		}
	}
}

func TestFailure(t *testing.T) {
	failed := 0
	f := &File{Fail: 503, FailPercent: 30}
	for roll := range 100 {
		if f.Failure(roll) == 503 {
			failed++
		}
	}
	if failed != 30 {
		t.Errorf("%d in 100 failed", failed)
	}
	if (&File{}).Failure(0) != 0 {
		t.Error("a file without fail failed")
	}
}

func BenchmarkAdler32(b *testing.B) {
	for b.Loop() {
		(&File{Size: 1e12}).Adler32()
	}
}

func BenchmarkRead(b *testing.B) {
	buf := make([]byte, 32<<10)
	r := (&Transfer{File: &File{Size: math.MaxInt64, Corrupt: -1}}).Reader(b.Context())
	b.SetBytes(int64(len(buf)))
	for b.Loop() {
		r.Read(buf)
	}
}
