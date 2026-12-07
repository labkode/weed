package yolo

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestParseUploads(t *testing.T) {
	for name, want := range map[string]File{
		"ok": {}, "OK": {}, "ok_cms": {Label: "_cms"},
		"latency20s":            {Latency: 20 * time.Second},
		"rate50mb":              {Rate: 50e6},
		"rate50mb-latency200ms": {Rate: 50e6, Latency: 200 * time.Millisecond},
		"rate50mblatency200ms":  {Rate: 50e6, Latency: 200 * time.Millisecond},
		"stall1gb":              {Stall: 1e9},
		"cut1gb":                {Cut: 1e9},
		"fail507":               {Fail: 507, FailPercent: 100},
		"fail507p10":            {Fail: 507, FailPercent: 10},
		"retry30s":              {Fail: 429, FailPercent: 100, RetryAfter: 30 * time.Second},
		"fail503p5-retry30s":    {Fail: 503, FailPercent: 5, RetryAfter: 30 * time.Second},
		"badsum":                {BadSum: true},

		"cut10mb-latency2s":                   {Cut: 10e6, Latency: 2 * time.Second},
		"latency2s-cut10mb":                   {Cut: 10e6, Latency: 2 * time.Second},
		"cut10mblatency2s":                    {Cut: 10e6, Latency: 2 * time.Second},
		"cut50mb-latency2s-rate25mb_cms":      {Cut: 50e6, Latency: 2 * time.Second, Rate: 25e6, Label: "_cms"},
		"rate50mb-badsum-fail503p30-retry60s": {Rate: 50e6, BadSum: true, Fail: 503, FailPercent: 30, RetryAfter: time.Minute},
	} {
		want.Corrupt = -1
		if f, err := limits.ParseUploads(name); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if *f != want {
			t.Errorf("%s: %+v, want %+v", name, *f, want)
		}
	}
	for name, want := range map[string]string{
		"": "no word", "hello": "is no word", "rat50mb": "is no word", "okay": "is no word",
		"ok-rate50mb": "ok comes alone", "rate50mb-ok": "ok comes alone", "rate50mbok": "ok comes alone",
		"cut10latency": "needs a unit", "cut10mbp30": "is no word", "rate50mb-rate10mb": "one at most",
		"fail503p30-retry60sp10": "the percentage is that of fail", "latency20mstall1gb": "is no word",
		"1gb": "is no word", "rate50mb-1gb": "is no word", "corrupt1gb": "is no word", "bigfile": "is no word",
		"cut0b": "some data comes first", "stall0b": "some data comes first",
		"cut1tb": "not less than the 1TB that this server allows (yolo.max_size)", "stall5tb": "yolo.max_size",
		"cut1gb-stall1gb": "one or the other", "latency1d": "yolo.max_silence", "fail200": "not a failure",
	} {
		if f, err := limits.ParseUploads(name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v, want %q", name, f, err, want)
		}
	}
}

func TestCheckUpload(t *testing.T) {
	for _, tc := range []struct {
		mode string
		size int64
		want string
	}{
		{"ok", -1, ""}, {"ok", 1e12, ""}, {"ok", 1e12 + 1, "yolo.max_size"},
		{"rate1mb", 86400e6, ""}, {"rate1mb", 86401e6, "yolo.max_time"}, {"rate1mb", -1, ""},
		{"rate1mb-cut1gb", 1e12, ""}, // it ends after 1 GB
	} {
		f, err := limits.ParseUploads(tc.mode)
		if err != nil {
			t.Fatal(err)
		}
		if err := limits.CheckUpload(f, tc.size); (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%d bytes to %s: %v, want %q", tc.size, tc.mode, err, tc.want)
		}
	}
}

func TestReceive(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789"), 1000)
	small := Limits{MaxSize: 9999, MaxSilence: 10 * time.Millisecond, MaxTime: time.Hour}
	for _, tc := range []struct {
		file   File
		limits Limits
		n      int
		err    error
	}{
		{File{}, limits, 10000, nil},
		{File{Cut: 1234}, limits, 1234, ErrCut},
		{File{Cut: 10001}, limits, 10000, nil},
		{File{Stall: 1234}, small, 1234, ErrStall},
		{File{Rate: 1e9}, limits, 10000, nil},
		{File{}, small, -1, ErrSize},
		{File{Cut: 5000}, small, 5000, ErrCut},
	} {
		for what, src := range map[string]io.Reader{"whole": bytes.NewReader(data), "by bytes": iotest.OneByteReader(bytes.NewReader(data))} {
			tr := &Transfer{File: &tc.file, Limits: tc.limits}
			got, err := io.ReadAll(tr.Receive(t.Context(), src))
			if !errors.Is(err, tc.err) || tc.n >= 0 && !bytes.Equal(got, data[:tc.n]) {
				t.Errorf("%+v, %s: %d bytes, %v", tc.file, what, len(got), err)
			}
			if stopped := tc.err == ErrCut || tc.err == ErrStall; stopped != (tr.Stopped() != nil) || tc.n >= 0 && tr.Bytes() != int64(tc.n) {
				t.Errorf("%+v, %s: stopped: %v, after %d bytes", tc.file, what, tr.Stopped(), tr.Bytes())
			}
		}
	}

	// One byte is wrong
	for what, src := range map[string]io.Reader{"whole": bytes.NewReader(data), "by bytes": iotest.OneByteReader(bytes.NewReader(data))} {
		got, err := io.ReadAll((&Transfer{File: &File{BadSum: true}, Limits: limits}).Receive(t.Context(), src))
		if err != nil || len(got) != len(data) || got[0] == data[0] || !bytes.Equal(got[1:], data[1:]) {
			t.Errorf("badsum, %s: %d bytes, %v", what, len(got), err)
		}
	}

	began := time.Now()
	io.Copy(io.Discard, (&Transfer{File: &File{Rate: 50000}, Limits: limits}).Receive(t.Context(), bytes.NewReader(data)))
	if took := time.Since(began); took < 80*time.Millisecond || took > 600*time.Millisecond {
		t.Errorf("10 kB, at 50 kB a second, took %v", took)
	}
}

func TestUploads(t *testing.T) {
	var u Uploads
	file := func(n int64) Upload { return Upload{Size: n, ModTime: time.Now()} }
	add := func(p string, up Upload, replace, replaced bool, want error) {
		t.Helper()
		if got, err := u.Add("/n/ok", p, up, replace); got != replaced || !errors.Is(err, want) {
			t.Errorf("Add %s: %t, %v", p, got, err)
		}
	}
	paths := func() string {
		var ps []string
		for e := u.order.Front(); e != nil; e = e.Next() {
			ps = append(ps, e.Value.(*remembered).path)
		}
		return strings.Join(ps, " ")
	}
	add("/n/ok/a/b/f", file(1), false, false, nil)
	add("/n/ok/a/b/f", file(2), false, false, fs.ErrExist)
	if up, ok := u.Get("/n/ok/a/b/f"); !ok || up.Size != 1 {
		t.Errorf("replaced: %+v", up)
	}
	add("/n/ok/a/b/f", file(2), true, true, nil)
	if up, ok := u.Get("/n/ok/a/b/f"); !ok || up.Size != 2 {
		t.Errorf("not replaced: %+v", up)
	}
	for _, dir := range []string{"/n/ok/a", "/n/ok/a/b"} { // those it is in, below the root
		if up, ok := u.Get(dir); !ok || !up.Dir {
			t.Errorf("%s: %+v %t", dir, up, ok)
		}
		add(dir, file(1), true, false, fs.ErrExist)
		add(dir, Upload{Dir: true}, true, false, fs.ErrExist)
	}
	if _, ok := u.Get("/n/ok"); ok {
		t.Error("the root is remembered")
	}
	add("/n/ok/a/bb", file(3), false, false, nil)

	if _, err := u.Rename("/n/ok/x", "/n/ok", "/n/ok/y", true); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Rename of nothing: %v", err)
	}
	if _, err := u.Rename("/n/ok/a/bb", "/n/ok", "/n/ok/a/b/f", false); !errors.Is(err, fs.ErrExist) {
		t.Errorf("Rename to another: %v", err)
	}
	if replaced, err := u.Rename("/n/ok/a/bb", "/n/ok", "/n/ok/a/b/f", true); err != nil || !replaced {
		t.Errorf("Rename over another: %v", err)
	}
	if up, _ := u.Get("/n/ok/a/b/f"); up.Size != 3 {
		t.Errorf("renamed: %+v", up)
	}
	add("/n/ok/a/b2", file(4), false, false, nil)
	if !u.Remove("/n/ok/a/b") || u.Remove("/n/ok/a/b") {
		t.Error("Remove")
	}
	if got := paths(); got != "/n/ok/a /n/ok/a/b2" {
		t.Errorf("after Remove of a directory: %s", got)
	}
	u.Remove("/n/ok/a")
	if u.memory != 0 || len(u.byPath) != 0 || u.order.Len() != 0 {
		t.Errorf("%d bytes for nothing", u.memory)
	}

	// The oldest are forgotten
	defer func(m int) { maxMemory = m }(maxMemory)
	maxMemory = 10 * (&remembered{path: "/n/ok/00"}).cost()
	for i := range 100 {
		add(fmt.Sprintf("/n/ok/%02d", i), file(1), false, false, nil)
	}
	if got := paths(); u.memory > maxMemory || len(u.byPath) != 10 || !strings.HasPrefix(got, "/n/ok/90 ") || !strings.HasSuffix(got, " /n/ok/99") {
		t.Errorf("%d bytes: %s", u.memory, got)
	}
}

// FuzzParseUploads checks that whatever its name, a directory of uploads is within the
// limits
func FuzzParseUploads(f *testing.F) {
	for _, s := range []string{"ok", "rate50mb-latency20s", "fail507p10-retry5s_cms", "cut1gb", "stall1kb-badsum"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		v, err := limits.ParseUploads(name)
		if err != nil {
			return
		}
		if v.Size != 0 || v.Latency < 0 || v.Latency > limits.MaxSilence || v.RetryAfter < 0 || v.RetryAfter > limits.MaxSilence || v.Rate < 0 ||
			v.Cut < 0 || v.Cut >= limits.MaxSize || v.Stall < 0 || v.Stall >= limits.MaxSize || v.Fail != 0 && (v.Fail < 400 || v.Fail > 599) ||
			v.FailPercent < 0 || v.FailPercent > 100 {
			t.Errorf("%q: %+v", name, *v)
		}
	})
}
