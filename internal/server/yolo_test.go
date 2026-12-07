package server

import (
	"bytes"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/labkode/weed/internal/config"
	"github.com/labkode/weed/internal/metrics"
	"github.com/labkode/weed/internal/testutil"
)

// withYolo enables virtual files, in place of those of a directory, with limits that
// tests can reach
func withYolo(cfg *config.Config) {
	cfg.Yolo, cfg.Directory = true, config.Default().Directory
	cfg.YoloMaxSize = "1GB"
	cfg.YoloMaxSilence = time.Second
	cfg.YoloMaxTime = time.Minute
	cfg.YoloMaxRequests = 10
}

func newYoloNode(t testing.TB, mod func(cfg *config.Config)) *node {
	return newNode(t, func(cfg *config.Config, _ string) {
		withYolo(cfg)
		if mod != nil {
			mod(cfg)
		}
	})
}

// get downloads p, from a byte on, and returns what came and how it ended
func (n *node) get(p string, from int) (status int, body []byte, err error) {
	n.t.Helper()
	req, _ := http.NewRequest("GET", n.url(p), nil)
	req.SetBasicAuth(basicUser, basicPass)
	if from > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", from))
	}
	resp, err := n.ts.Client().Do(req)
	if err != nil {
		n.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

func TestYolo(t *testing.T) {
	n := newYoloNode(t, nil)
	const size = 3000000
	resp, body := n.do("GET", "/3mb", "", "Want-Digest", "adler32", "Want-Repr-Digest", "adler=9")
	sum := adler32.Checksum([]byte(body))
	if resp.StatusCode != 200 || len(body) != size || resp.ContentLength != size {
		t.Fatalf("GET: %d, %d bytes", resp.StatusCode, len(body))
	}
	if got := resp.Header.Get("Digest"); got != fmt.Sprintf("adler32=%08x", sum) {
		t.Errorf("Digest: %s, want %08x", got, sum)
	}
	if got := resp.Header.Get("Repr-Digest"); got != "adler=:"+b64(adler(body))+":" {
		t.Errorf("Repr-Digest: %s", got)
	}

	// HEAD, PROPFIND and a range say the same, whatever the directory: Rucio adds some
	head, _ := n.do("HEAD", "/test/ab/cd/3mb", "", "Want-Digest", "md5, adler32;q=0.5")
	if head.StatusCode != 200 || head.ContentLength != size || head.Header.Get("Digest") != resp.Header.Get("Digest") ||
		head.Header.Get("ETag") != resp.Header.Get("ETag") || head.Header.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("HEAD: %d %v", head.StatusCode, head.Header)
	}
	pf, xml := n.do("PROPFIND", "/test/ab/cd/3mb", "", "Depth", "0")
	for _, want := range []string{"<D:href>/webdav/test/ab/cd/3mb</D:href>", "<D:getcontentlength>3000000<", "<D:resourcetype></D:resourcetype>", "<D:getetag>" + resp.Header.Get("ETag") + "<"} {
		if pf.StatusCode != 207 || !strings.Contains(xml, want) {
			t.Errorf("PROPFIND: %d, without %s: %s", pf.StatusCode, want, xml)
		}
	}
	if status, part, err := n.get("/3mb", 2999000); status != 206 || err != nil || !bytes.Equal(part, []byte(body)[2999000:]) {
		t.Errorf("Range: %d, %d bytes, %v", status, len(part), err)
	}
	if resp, parts := n.do("GET", "/3mb-rate100mb", "", "Range", "bytes=0-9,1048570-1048589"); resp.StatusCode != 206 ||
		!strings.Contains(parts, body[:10]) || !strings.Contains(parts, body[1048570:1048590]) {
		t.Errorf("two ranges: %d", resp.StatusCode)
	}
	if status := n.status("GET", "/3mb", "", "If-None-Match", resp.Header.Get("ETag")); status != 304 {
		t.Errorf("If-None-Match: %d", status)
	}
	if _, other := n.do("GET", "/3mb_2.root", ""); other == body || len(other) != size {
		t.Error("another label, the same content")
	}
	if status := n.status("GET", "/3mb", "", "Authorization", "none"); status != 401 {
		t.Errorf("without credentials: %d", status)
	}

	// Directories: what is in them is not listed, but how files are named is
	for _, p := range []string{"/", "/test/"} {
		if resp, xml := n.do("PROPFIND", p, "", "Depth", "1"); resp.StatusCode != 207 || !strings.Contains(xml, "<D:collection") || strings.Count(xml, "<D:response>") != 1 {
			t.Errorf("PROPFIND %s: %d %s", p, resp.StatusCode, xml)
		}
		if resp, text := n.do("GET", p, ""); resp.StatusCode != 200 || !strings.Contains(text, "latency20s") || !strings.Contains(text, "1GB at most") {
			t.Errorf("GET %s: %d %s", p, resp.StatusCode, text)
		}
	}
	if status := n.status("PROPFIND", "/", ""); status != 403 {
		t.Errorf("PROPFIND of infinite depth: %d", status)
	}
}

// What weed does not serve gets the same answer whatever the method, at once
func TestYoloRefuses(t *testing.T) {
	n := newYoloNode(t, nil)
	refused := metrics.YoloRequests.Get("refused")
	began := time.Now()
	for _, name := range []string{"5gb", "1mb-latency2d", "1gb-rate1kb", "hello", "1mb-latncy1s"} {
		for _, method := range []string{"GET", "HEAD", "PROPFIND", "PUT", "DELETE", "MKCOL", "LOCK", "COPY", "OPTIONS"} {
			if status := n.status(method, "/"+name, "", "Depth", "0", "Destination", "https://example.org/x"); status != 400 {
				t.Errorf("%s %s: %d", method, name, status)
			}
		}
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("refusing took %v", took)
	}
	if n := metrics.YoloRequests.Get("refused") - refused; n != 45 {
		t.Errorf("%d counted", n)
	}
	if _, text := n.do("GET", "/5gb", ""); text != "Not a virtual file: 5gb is more than the 1GB that this server allows (yolo.max_size)\n" {
		t.Errorf("GET 5gb: %q", text)
	}

	// They are only read
	for _, method := range []string{"PUT", "DELETE", "MKCOL", "MOVE", "LOCK", "UNLOCK", "PROPPATCH", "POST"} {
		for _, p := range []string{"/1mb", "/", "/test/"} {
			resp, _ := n.do(method, p, "", "Destination", n.url("/x"))
			if resp.StatusCode != 405 || !strings.Contains(resp.Header.Get("Allow"), "PROPFIND") {
				t.Errorf("%s %s: %d", method, p, resp.StatusCode)
			}
		}
	}
	if status := n.status("COPY", "/1mb", "", "Destination", n.url("/x")); status != 403 {
		t.Errorf("COPY within weed: %d", status)
	}
	if status := n.status("COPY", "/1mb", "", "Source", "https://example.org/x"); status != 403 {
		t.Errorf("COPY into a virtual file: %d", status)
	}
	if resp, _ := n.do("OPTIONS", "/1mb", ""); resp.StatusCode != 200 || resp.Header.Get("DAV") == "" || strings.Contains(resp.Header.Get("Allow"), "PUT") {
		t.Errorf("OPTIONS: %d %v", resp.StatusCode, resp.Header)
	}
}

// weed serves virtual files or real ones, never both
func TestYoloOrRealFiles(t *testing.T) {
	// Real files, whatever their names
	n := newNode(t, nil)
	if status := n.status("GET", "/1mb", ""); status != 404 {
		t.Errorf("GET of a file that does not exist: %d", status)
	}
	n.write("/1mb", "real")
	if _, body := n.do("GET", "/1mb", ""); body != "real" {
		t.Errorf("GET: %q", body)
	}

	// Virtual files: the directory that weed runs in, which it serves unless
	// server.dir is set, is neither read nor written
	dir := t.TempDir()
	t.Chdir(dir)
	for _, name := range []string{"real", "1kb"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("real"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	n = newYoloNode(t, nil)
	if _, body := n.do("GET", "/1kb", ""); len(body) != 1000 {
		t.Errorf("GET of a file that is also on the disk: %q", body)
	}
	for _, method := range []string{"GET", "HEAD", "PROPFIND", "DELETE", "PUT", "MKCOL", "LOCK", "PROPPATCH"} {
		if status := n.status(method, "/real", "x", "Depth", "0"); status != 400 {
			t.Errorf("%s of a real file: %d", method, status)
		}
	}
	for _, method := range []string{"COPY", "MOVE"} {
		n.status(method, "/real", "", "Destination", n.url("/2kb"))
		n.status(method, "/1kb", "", "Destination", n.url("/real"))
		n.status(method, "/1kb", "", "Destination", n.url("/2kb"))
	}
	n.status("DELETE", "/1kb", "")
	n.status("PUT", "/2kb", "x")
	n.status("MKCOL", "/dir/", "")
	if _, xml := n.do("PROPFIND", "/", "", "Depth", "1"); strings.Count(xml, "<D:response>") != 1 {
		t.Errorf("PROPFIND lists files: %s", xml)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("the directory was written: %v", entries)
	}
	for _, e := range entries {
		if b, _ := os.ReadFile(filepath.Join(dir, e.Name())); string(b) != "real" {
			t.Errorf("%s was written: %q", e.Name(), b)
		}
	}

	// Both: weed does not start
	cfg := *n.srv.Config
	cfg.Directory = dir
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "either virtual files or a directory") {
		t.Errorf("with server.dir: %v", err)
	}
	// Nor does it serve the directory if its limits, which Validate checks, are wrong
	cfg.YoloMaxSize = ""
	w := httptest.NewRecorder()
	New(&cfg).Handler.ServeHTTP(w, httptest.NewRequest("GET", "/webdav/real", nil))
	if w.Code != 400 {
		t.Errorf("without limits: %d", w.Code)
	}
}

func TestYoloLatency(t *testing.T) {
	n := newYoloNode(t, nil)
	for _, method := range []string{"GET", "HEAD", "PROPFIND"} {
		began := time.Now()
		status := n.status(method, "/1kb-latency300ms", "", "Depth", "0")
		if took := time.Since(began); status/100 != 2 || took < 300*time.Millisecond || took > 900*time.Millisecond {
			t.Errorf("%s: %d in %v", method, status, took)
		}
	}
}

func TestYoloFail(t *testing.T) {
	n := newYoloNode(t, nil)
	for _, method := range []string{"GET", "HEAD", "PROPFIND"} {
		if status := n.status(method, "/1mb-fail404", "", "Depth", "0"); status != 404 {
			t.Errorf("%s: %d", method, status)
		}
	}
	for name, want := range map[string][2]string{"1kb-retry1s": {"429", "1"}, "1kb-fail503-retry200ms": {"503", "1"}, "1kb-fail500": {"500", ""}} {
		if resp, _ := n.do("GET", "/"+name, ""); strconv.Itoa(resp.StatusCode) != want[0] || resp.Header.Get("Retry-After") != want[1] {
			t.Errorf("%s: %d, Retry-After %q", name, resp.StatusCode, resp.Header.Get("Retry-After"))
		}
	}
	failed := 0
	for range 400 {
		switch status := n.status("GET", "/1b-fail503p30", ""); status {
		case 503:
			failed++
		case 200:
		default:
			t.Fatalf("%d", status)
		}
	}
	if failed < 70 || failed > 170 { // 120, give or take more than 5 standard deviations
		t.Errorf("%d of 400 requests failed, not about 30%%", failed)
	}
}

// The data before the connection is dropped comes whole, and a client that resumes
// gets the rest
func TestYoloCut(t *testing.T) {
	n := newYoloNode(t, nil)
	testYoloCut(t, n)
}

func testYoloCut(t *testing.T, n *node) {
	_, whole, err := n.get("/3mb", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"3mb-cut1234567b", "3mb-stall1234567b"} {
		dropped := metrics.YoloRequests.Get("dropped")
		began := time.Now()
		status, body, err := n.get("/"+name, 0)
		if status != 200 || !errors.Is(err, io.ErrUnexpectedEOF) || !bytes.Equal(body, whole[:1234567]) {
			t.Errorf("%s: %d, %d bytes, %v", name, status, len(body), err)
		}
		if took := time.Since(began); strings.Contains(name, "stall") != (took > time.Second) {
			t.Errorf("%s: dropped after %v", name, took)
		}
		eventually(t, "the request to be counted", func() bool { return metrics.YoloRequests.Get("dropped") == dropped+1 })
		status, rest, err := n.get("/"+name, len(body))
		if status != 206 || err != nil || !bytes.Equal(append(body, rest...), whole) {
			t.Errorf("%s, resumed: %d, %d bytes, %v", name, status, len(rest), err)
		}
	}
}

// What comes before a stall comes at once, not when the connection is dropped, and so
// does what trickles
func TestYoloStallSendsWhatCameBefore(t *testing.T) {
	testYoloStall(t, newYoloNode(t, func(cfg *config.Config) { cfg.YoloMaxSilence = 20 * time.Second }))
}

func testYoloStall(t *testing.T, n *node) {
	for _, name := range []string{"1mb-stall5b", "30b-rate10b"} {
		req, _ := http.NewRequest("GET", n.url("/"+name), nil)
		req.SetBasicAuth(basicUser, basicPass)
		began := time.Now()
		resp, err := n.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 5)
		_, err = io.ReadFull(resp.Body, got)
		if took := time.Since(began); err != nil || took > 2*time.Second {
			t.Errorf("%s: the first bytes came after %v, %v", name, took, err)
		}
		resp.Body.Close()
	}
}

func TestYoloCorrupt(t *testing.T) {
	n := newYoloNode(t, nil)
	_, want := n.do("GET", "/2mb", "")
	resp, got := n.do("GET", "/2mb-corrupt1500000b", "", "Want-Digest", "adler32")
	if got == want || got[:1500000] != want[:1500000] || got[1500001:] != want[1500001:] ||
		resp.Header.Get("Digest") != fmt.Sprintf("adler32=%08x", adler32.Checksum([]byte(want))) {
		t.Error("corrupt: not one wrong byte, and the right checksum")
	}
	resp, got = n.do("GET", "/2mb-badsum", "", "Want-Digest", "adler32")
	if got != want || resp.Header.Get("Digest") == fmt.Sprintf("adler32=%08x", adler32.Checksum([]byte(want))) {
		t.Error("badsum: not the right data, and a wrong checksum")
	}
}

func TestYoloLimits(t *testing.T) {
	// At most so many requests at once, and the next one once one has ended
	n := newYoloNode(t, func(cfg *config.Config) { cfg.YoloMaxRequests = 2 })
	done := make(chan int)
	for range 2 {
		go func() { done <- n.status("GET", "/1kb-latency1s", "") }()
	}
	eventually(t, "the requests", func() bool { return n.srv.inProgress.status().Total[kindDownload] == 2 })
	time.Sleep(50 * time.Millisecond) // until they are about to wait
	if resp, _ := n.do("HEAD", "/1kb", ""); resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" {
		t.Errorf("a request too many: %d", resp.StatusCode)
	}
	for range 2 {
		if status := <-done; status != 200 {
			t.Errorf("a request in progress: %d", status)
		}
	}
	eventually(t, "a request to be served", func() bool { return n.status("HEAD", "/1kb", "") == 200 })

	// A client too slow, though the name is not
	n = newYoloNode(t, func(cfg *config.Config) { cfg.YoloMaxTime = 500 * time.Millisecond })
	dropped := metrics.YoloRequests.Get("dropped")
	req, _ := http.NewRequest("GET", n.url("/1gb"), nil)
	req.SetBasicAuth(basicUser, basicPass)
	resp, err := n.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	eventually(t, "the request to be dropped", func() bool { return metrics.YoloRequests.Get("dropped") == dropped+1 })
	if read, err := io.Copy(io.Discard, resp.Body); err == nil {
		t.Errorf("the file came whole, %d bytes", read)
	}
	if status := n.status("GET", "/1kb", ""); status != 200 {
		t.Errorf("the next request: %d", status)
	}
}

// The credentials that do not cover a virtual file do not read it
func TestYoloMacaroon(t *testing.T) {
	n := newYoloNode(t, nil)
	mac, _ := n.mint("/1kb_a", `{"caveats":["activity:DOWNLOAD"]}`)
	for p, want := range map[string]int{"/1kb_a": 200, "/1kb_b": 403, "/": 403} {
		if status := n.status("GET", p, "", "Authorization", "Bearer "+mac); status != want {
			t.Errorf("GET %s: %d, want %d", p, status, want)
		}
	}
}

func TestYoloToken(t *testing.T) {
	iss := testutil.NewIssuer(t)
	issuers := iss.WriteIssuers(tokenAudience, "/")
	n := newYoloNode(t, func(cfg *config.Config) { cfg.TokenIssuers, cfg.TokenCAPath = issuers, iss.CAFile })
	for _, tc := range []struct {
		scope, method, path string
		want                int
	}{
		{"storage.read:/", "GET", "/1kb", 200}, {"storage.read:/test", "GET", "/test/1kb", 200}, {"storage.read:/test/", "GET", "/test/1kb", 200},
		{"storage.read:/data", "GET", "/test/1kb", 403}, {"storage.create:/test", "GET", "/test/1kb", 403},
		// A scope for a directory, and 1kb is a file
		{"storage.read:/1kb/", "GET", "/1kb", 403}, {"storage.read:/1kb/", "PROPFIND", "/1kb", 403},
		{"storage.read:/test/", "PROPFIND", "/test/", 207},
	} {
		resp, _ := n.do(tc.method, tc.path, "", append([]string{"Depth", "0"}, bearer(iss.Token(tokenAudience, tc.scope, map[string]interface{}{"sub": "alice"}))...)...)
		if resp.StatusCode != tc.want {
			t.Errorf("%s %s with %s: %d, want %d", tc.method, tc.path, tc.scope, resp.StatusCode, tc.want)
		}
	}
}

func TestYoloPush(t *testing.T) {
	passive := newNode(t, nil)
	host := func() string { u, _ := url.Parse(passive.ts.URL); return u.Hostname() }()
	active := newYoloNode(t, func(cfg *config.Config) {
		cfg.YoloTPCHosts = []string{host}
		cfg.TPCStallTimeout = 300 * time.Millisecond
	})
	basic := "Basic " + b64([]byte(basicUser+":"+basicPass))
	push := func(name string, headers ...string) (int, string) {
		return copyTPC(t, active, "/"+name, append([]string{"Destination", passive.url("/copy"), "TransferHeaderAuthorization", basic}, headers...)...)
	}
	_, want := active.do("GET", "/3mb", "")
	digest := []string{"Repr-Digest", "adler=:" + b64(adler(want)) + ":"}

	for _, headers := range [][]string{nil, digest} {
		os.Remove(filepath.Join(passive.dir, "copy"))
		code, body := push("3mb", headers...)
		expectSuccess(t, code, body)
		if got, _ := passive.read("/copy"); got != want {
			t.Errorf("%d bytes were copied, not those of the file", len(got))
		}
	}
	os.Remove(filepath.Join(passive.dir, "copy"))

	for name, reason := range map[string]string{
		"3mb-cut1mb":   "cut, as its name asks",
		"3mb-stall1mb": "stalled",
	} {
		code, body := push(name)
		expectFailure(t, code, body, reason)
	}
	code, body := push("3mb-corrupt1mb", digest...)
	expectFailure(t, code, body, "checksum mismatch")
	if _, ok := passive.read("/copy"); ok {
		t.Error("a bad copy was stored")
	}
	if code, _ := push("3mb-fail503"); code != 503 {
		t.Errorf("fail503: %d", code)
	}
	if code, _ := push("5gb"); code != 400 {
		t.Errorf("5gb: %d", code)
	}

	// A door that redirects to the disk server, as EOS's: the file is sent once
	door := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, passive.url("/copy"), http.StatusTemporaryRedirect)
	}))
	defer door.Close()
	code, body = copyTPC(t, active, "/3mb", append(digest, "Destination", door.URL+"/door", "TransferHeaderAuthorization", basic)...)
	expectSuccess(t, code, body)
	if got, _ := passive.read("/copy"); got != want {
		t.Errorf("%d bytes were copied after a redirect", len(got))
	}
}

func TestYoloPull(t *testing.T) {
	active, passive := newNode(t, nil), newYoloNode(t, nil)
	_, want := passive.do("GET", "/3mb", "")
	headers := []string{"TransferHeaderAuthorization", "Basic " + b64([]byte(basicUser+":"+basicPass)), "Repr-Digest", "adler=:" + b64(adler(want)) + ":"}
	code, body := copyTPC(t, active, "/copy", append(headers, "Source", passive.url("/3mb"))...)
	expectSuccess(t, code, body)
	if got, _ := active.read("/copy"); got != want {
		t.Errorf("%d bytes were copied, not those of the file", len(got))
	}
	for name, reason := range map[string]string{
		"3mb-badsum": "source reports adler", "3mb-corrupt1mb": "received data has adler", "3mb-cut1mb": "after", "3mb-fail404": "404",
	} {
		code, body := copyTPC(t, active, "/bad", append(headers, "Source", passive.url("/"+name))...)
		expectFailure(t, code, body, reason)
	}
}

// Virtual files go only where the administrator lets them
func TestYoloTPCHosts(t *testing.T) {
	received := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received = true }))
	defer ts.Close()
	for _, hosts := range [][]string{nil, {"example.org", "*.example.org", "127.0.0.10", "27.0.0.1"}} {
		n := newYoloNode(t, func(cfg *config.Config) { cfg.YoloTPCHosts = hosts })
		resp, body := n.do("COPY", "/1mb", "", "Destination", ts.URL+"/x")
		if resp.StatusCode != 403 || !strings.Contains(body, "yolo.tpc_hosts does not list it") || received {
			t.Errorf("%v: %d %s", hosts, resp.StatusCode, body)
		}
	}
}
