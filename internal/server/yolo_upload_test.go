package server

import (
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/labkode/weed/internal/config"
	"github.com/labkode/weed/internal/metrics"
	"github.com/labkode/weed/internal/testutil"
)

func adlerHex(s string) string { return fmt.Sprintf("%08x", adler32.Checksum([]byte(s))) }

// uploaded checks what is known of an upload
func (n *node) uploaded(p, data string) {
	n.t.Helper()
	resp, _ := n.do("HEAD", p, "", "Want-Digest", "adler32", "Want-Repr-Digest", "adler=9")
	if resp.StatusCode != 200 || resp.ContentLength != int64(len(data)) || resp.Header.Get("Digest") != "adler32="+adlerHex(data) ||
		resp.Header.Get("Repr-Digest") != "adler=:"+b64(adler(data))+":" || resp.Header.Get("ETag") == "" || resp.Header.Get("Last-Modified") == "" {
		n.t.Errorf("HEAD %s: %d %v", p, resp.StatusCode, resp.Header)
	}
	pf, xml := n.do("PROPFIND", p, "", "Depth", "0")
	for _, want := range []string{"<D:href>/webdav" + p + "</D:href>", fmt.Sprintf("<D:getcontentlength>%d<", len(data)), "<D:resourcetype></D:resourcetype>"} {
		if pf.StatusCode != 207 || !strings.Contains(xml, want) {
			n.t.Errorf("PROPFIND %s: %d, without %s: %s", p, pf.StatusCode, want, xml)
		}
	}
}

// expect checks the status of a request
func (n *node) expect(want int, method, p, body string, headers ...string) {
	n.t.Helper()
	if resp, text := n.do(method, p, body, headers...); resp.StatusCode != want {
		n.t.Errorf("%s %s %v: %d, want %d: %s", method, p, headers, resp.StatusCode, want, text)
	}
}

func TestYoloUpload(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	n := newYoloNode(t, nil)
	testYoloUpload(t, n)
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("files on the disk: %v", entries)
	}
}

func testYoloUpload(t *testing.T, n *node) {
	const f = "/null/ok/test/ab/cd/f.root"
	depth0 := []string{"Depth", "0"}
	data := strings.Repeat("some data ", 500000)

	// As storage does: nothing, then the upload, then what it was, but for its data
	n.expect(404, "HEAD", f, "")
	n.expect(404, "PROPFIND", f, "", depth0...)
	n.expect(404, "GET", f, "")
	bytes := metrics.UploadBytes.Get()
	resp, _ := n.do("PUT", f, data)
	if resp.StatusCode != 201 || resp.Header.Get("Repr-Digest") != "adler=:"+b64(adler(data))+":" {
		t.Errorf("PUT: %d %v", resp.StatusCode, resp.Header)
	}
	eventually(t, "the upload to be counted", func() bool { return metrics.UploadBytes.Get() == bytes+int64(len(data)) })
	n.uploaded(f, data)
	if head, _ := n.do("HEAD", f, ""); head.Header.Get("ETag") != resp.Header.Get("ETag") {
		t.Errorf("ETag: %s, and %s of PUT", head.Header.Get("ETag"), resp.Header.Get("ETag"))
	}
	if resp, text := n.do("GET", f, ""); resp.StatusCode != 405 || !strings.Contains(text, "cannot be read") || strings.Contains(resp.Header.Get("Allow"), "GET") {
		t.Errorf("GET: %d %s", resp.StatusCode, text)
	}
	// Its directories are, with or without a slash
	for _, p := range []string{"/null", "/null/", "/null/ok", "/null/ok/", "/null/rate50mb/", "/null/ok/test", "/null/ok/test/ab/", "/null/ok/test/ab/cd"} {
		if resp, xml := n.do("PROPFIND", p, "", depth0...); resp.StatusCode != 207 || !strings.Contains(xml, "<D:collection") {
			t.Errorf("PROPFIND %s: %d %s", p, resp.StatusCode, xml)
		}
		if p != "/null/ok/test" {
			n.expect(405, "PUT", p, "x")
		}
	}
	n.expect(404, "PROPFIND", "/null/ok/other/", "", depth0...)
	n.expect(404, "HEAD", f+"/", "")
	if resp, text := n.do("GET", "/null/", ""); resp.StatusCode != 200 || !strings.Contains(text, "fail507p10") {
		t.Errorf("GET /null/: %d %s", resp.StatusCode, text)
	}

	// Uploads replace others, unless told not to
	n.expect(412, "PUT", f, "new", "If-None-Match", "*")
	n.uploaded(f, data)
	n.expect(204, "PUT", f, "new")
	n.uploaded(f, "new")
	n.expect(204, "PUT", f, "")
	n.uploaded(f, "")

	// The client's checksum is checked
	n.expect(201, "PUT", "/null/ok/sum", "data", "Repr-Digest", "adler=:"+b64(adler("data"))+":")
	n.expect(412, "PUT", "/null/ok/badsum", "data", "Repr-Digest", "adler=:"+b64(adler("other"))+":")
	n.expect(404, "HEAD", "/null/ok/badsum", "")
	n.expect(400, "PUT", "/null/ok/part", "data", "Content-Range", "bytes 0-3/8")

	// As rucio upload does: to another name, then renamed
	n.expect(201, "MKCOL", "/null/ok/dir/", "")
	n.expect(405, "MKCOL", "/null/ok/dir", "")
	n.expect(405, "MKCOL", "/null/ok", "")
	n.expect(415, "MKCOL", "/null/ok/dir2", "<xml/>")
	n.expect(201, "PUT", "/null/ok/dir/f.rucio.upload", "data")
	n.expect(201, "MOVE", "/null/ok/dir/f.rucio.upload", "", "Destination", n.url("/null/ok/dir/f"))
	n.expect(404, "HEAD", "/null/ok/dir/f.rucio.upload", "")
	n.uploaded("/null/ok/dir/f", "data")
	n.expect(201, "PUT", "/null/ok/dir/g", "data2")
	n.expect(412, "MOVE", "/null/ok/dir/g", "", "Destination", n.url("/null/ok/dir/f"), "Overwrite", "F")
	n.expect(204, "MOVE", "/null/ok/dir/g", "", "Destination", n.url("/null/ok/dir/f"))
	n.uploaded("/null/ok/dir/f", "data2")
	n.expect(404, "MOVE", "/null/ok/dir/g", "", "Destination", n.url("/null/ok/dir/h"))
	for to, want := range map[string]int{"/null/ok/dir/f": 403, "/null/ok/dir": 403, "/null/ok": 403, "/null": 403, "/1mb": 403, "/x": 403, "/null/rat50mb/f": 400} {
		n.expect(want, "MOVE", "/null/ok/dir/f", "", "Destination", n.url(to))
	}
	n.expect(403, "MOVE", "/null/ok/dir", "", "Destination", n.url("/null/ok/dir2"))
	n.expect(405, "MOVE", "/1mb", "", "Destination", n.url("/null/ok/f"))

	// As Rucio's reaper does
	n.expect(204, "DELETE", "/null/ok/dir/f", "")
	n.expect(404, "DELETE", "/null/ok/dir/f", "")
	n.expect(204, "DELETE", "/null/ok/test/", "")
	n.expect(404, "HEAD", f, "")
	for _, p := range []string{"/null", "/null/", "/null/ok", "/null/ok/"} {
		n.expect(403, "DELETE", p, "")
	}
}

// Uploads go nowhere else, and typos do not pass for a directory that takes them
func TestYoloUploadRefuses(t *testing.T) {
	n := newYoloNode(t, nil)
	for _, p := range []string{"/null/f", "/null/rat50mb/f", "/null/ok-cut1gb/f", "/null/1gb/f", "/null/latency2d/f", "/null/cut5gb/f", "/null/ok/" + strings.Repeat("x/", 2100) + "f"} {
		for _, method := range []string{"GET", "HEAD", "PROPFIND", "PUT", "MKCOL", "DELETE", "MOVE", "COPY", "LOCK", "OPTIONS"} {
			n.expect(400, method, p, "", "Depth", "0", "Destination", n.url("/null/ok/f"))
		}
	}
	if _, text := n.do("PUT", "/null/f", "x"); !strings.Contains(text, "/webdav/null/ok/") {
		t.Errorf("no hint: %s", text)
	}
	for _, p := range []string{"/1kb", "/null1/1kb", "/test/null/ok/1kb"} {
		n.expect(405, "PUT", p, "x")
	}
	for _, method := range []string{"LOCK", "UNLOCK", "PROPPATCH", "POST"} {
		n.expect(405, method, "/null/ok/f", "")
	}
	n.expect(201, "PUT", "/null/ok/f", "x")
	n.expect(403, "COPY", "/null/ok/f", "", "Destination", n.url("/null/ok/g"))
	n.expect(403, "COPY", "/null/ok/f", "", "Destination", "https://example.org/g")
	n.expect(403, "COPY", "/1kb", "", "Destination", n.url("/null/ok/g"))
	n.expect(403, "PROPFIND", "/null/ok/", "", "Depth", "infinity")
	if resp, _ := n.do("OPTIONS", "/null/ok/f", ""); resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Allow"), "PUT") {
		t.Errorf("OPTIONS: %d %v", resp.StatusCode, resp.Header)
	}
	n.expect(401, "PUT", "/null/ok/f", "x", "Authorization", "none")

	refused, served := metrics.YoloRequests.Get("refused"), metrics.YoloRequests.Get("served")
	n.expect(405, "GET", "/null/ok/f", "")
	n.expect(200, "HEAD", "/null/ok/f", "")
	if r, s := metrics.YoloRequests.Get("refused")-refused, metrics.YoloRequests.Get("served")-served; r != 1 || s != 1 {
		t.Errorf("%d counted as refused and %d as served", r, s)
	}

	// Larger than the limits: at once if the size is known
	n = newYoloNode(t, func(cfg *config.Config) { cfg.YoloMaxSize = "1kb" })
	n.expect(201, "PUT", "/null/ok/f", strings.Repeat("x", 1000))
	n.expect(413, "PUT", "/null/ok/g", strings.Repeat("x", 1001))
	req, _ := http.NewRequest("PUT", n.url("/null/ok/g"), io.MultiReader(strings.NewReader(strings.Repeat("x", 1001)))) // chunked
	req.SetBasicAuth(basicUser, basicPass)
	if resp, err := n.ts.Client().Do(req); err != nil || resp.StatusCode != 413 {
		t.Errorf("a chunked upload too large: %v %v", resp, err)
	}
	n.expect(413, "PUT", "/null/rate10b/g", strings.Repeat("x", 700)) // more than a minute
	n.expect(404, "HEAD", "/null/ok/g", "")
}

func TestYoloUploadFails(t *testing.T) {
	n := newYoloNode(t, nil)
	testYoloUploadDropped(t, n)

	// Only uploads fail: what comes before them and after does not
	failed := metrics.YoloRequests.Get("failed")
	n.expect(507, "PUT", "/null/fail507/f", "x")
	n.expect(404, "HEAD", "/null/fail507/f", "")
	n.expect(201, "MKCOL", "/null/fail507/d", "")
	if got := metrics.YoloRequests.Get("failed"); got != failed+1 {
		t.Errorf("%v failed", got-failed)
	}
	if resp, _ := n.do("PUT", "/null/retry1s/f", "x"); resp.StatusCode != 429 || resp.Header.Get("Retry-After") != "1" {
		t.Errorf("retry1s: %d %v", resp.StatusCode, resp.Header)
	}
	count := 0
	for range 400 {
		switch status := n.status("PUT", "/null/fail507p30/f", "x"); status {
		case 507:
			count++
		case 201, 204:
		default:
			t.Fatalf("%d", status)
		}
	}
	if count < 70 || count > 170 { // 120, give or take more than 5 standard deviations
		t.Errorf("%d of 400 uploads failed, not about 30%%", count)
	}

	// A wrong byte is found by the server, or else by the client
	n.expect(412, "PUT", "/null/badsum/f", "data", "Repr-Digest", "adler=:"+b64(adler("data"))+":")
	n.expect(404, "HEAD", "/null/badsum/f", "")
	n.expect(201, "PUT", "/null/badsum/f", "data")
	if resp, _ := n.do("HEAD", "/null/badsum/f", "", "Want-Digest", "adler32"); resp.ContentLength != 4 || resp.Header.Get("Digest") == "adler32="+adlerHex("data") {
		t.Errorf("badsum: %v", resp.Header)
	}

	began := time.Now()
	n.expect(201, "PUT", "/null/rate1mb/f", strings.Repeat("x", 500000))
	if took := time.Since(began); took < 300*time.Millisecond || took > 3*time.Second {
		t.Errorf("500 kB, at 1 MB a second, took %v", took)
	}
	for _, method := range []string{"PUT", "HEAD", "PROPFIND", "DELETE"} {
		began = time.Now()
		n.status(method, "/null/latency300ms/f", "", "Depth", "0")
		if took := time.Since(began); took < 300*time.Millisecond || took > 900*time.Millisecond {
			t.Errorf("latency300ms: %s took %v", method, took)
		}
	}
}

// testYoloUploadDropped checks that uploads are dropped, without an answer, and that
// nothing is remembered of them
func testYoloUploadDropped(t *testing.T, n *node) {
	for _, tc := range []struct {
		mode string
		size int
		drop bool
	}{{"cut1mb", 5000000, true}, {"cut1mb", 999999, false}, {"stall1mb", 5000000, true}} {
		dropped := metrics.YoloRequests.Get("dropped")
		p := fmt.Sprintf("/null/%s/%d", tc.mode, tc.size)
		req, _ := http.NewRequest("PUT", n.url(p), strings.NewReader(strings.Repeat("x", tc.size)))
		req.SetBasicAuth(basicUser, basicPass)
		began := time.Now()
		resp, err := n.ts.Client().Do(req)
		if err == nil {
			resp.Body.Close()
		}
		took := time.Since(began)
		if !tc.drop {
			if err != nil || resp.StatusCode != 201 {
				t.Errorf("%s: %v %v", p, resp, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: answered %d", p, resp.StatusCode)
		}
		if stall := strings.HasPrefix(tc.mode, "stall"); stall != (took > time.Second) { // yolo.max_silence
			t.Errorf("%s: dropped after %v", p, took)
		}
		eventually(t, "the request to be counted", func() bool { return metrics.YoloRequests.Get("dropped") == dropped+1 })
		n.expect(404, "HEAD", p, "")
	}
}

// withShortTime drops clients soon
func withShortTime(cfg *config.Config) {
	withYolo(cfg)
	cfg.YoloMaxTime, cfg.YoloMaxSilence = 500*time.Millisecond, 100*time.Millisecond
}

// Clients that wait are dropped after yolo.max_time
func TestYoloTime(t *testing.T) { testYoloTime(t, newYoloNode(t, withShortTime)) }

func testYoloTime(t *testing.T, n *node) {
	auth := "Authorization: Basic " + b64([]byte(basicUser+":"+basicPass)) + "\r\n"
	for what, request := range map[string]string{
		// Until then, or a cut, the client would send no more, whatever its upload has left
		"an upload that comes no further":       "PUT /webdav/null/ok/f HTTP/1.1\r\nHost: weed\r\n" + auth + "Content-Length: 1000\r\n\r\nsome data",
		"one without a length":                  "PUT /webdav/null/ok/f HTTP/1.1\r\nHost: weed\r\n" + auth + "Transfer-Encoding: chunked\r\n\r\n9\r\nsome data\r\n",
		"one that is cut, and comes no further": "PUT /webdav/null/cut5b/f HTTP/1.1\r\nHost: weed\r\n" + auth + "Content-Length: 1000\r\n\r\nsome data",
		"a download that is not read":           "GET /webdav/1gb HTTP/1.1\r\nHost: weed\r\n" + auth + "\r\n",
	} {
		dropped := metrics.YoloRequests.Get("dropped")
		conn, err := net.Dial("tcp", n.ts.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, request)
		began := time.Now()
		eventually(t, what+" to start", func() bool { return n.inProgress() > 0 || metrics.YoloRequests.Get("dropped") > dropped })
		eventually(t, what+" to end", func() bool { return n.inProgress() == 0 })
		eventually(t, what+" to be counted", func() bool { return metrics.YoloRequests.Get("dropped") == dropped+1 })
		if took := time.Since(began); took > 3*time.Second {
			t.Errorf("%s: dropped after %v", what, took)
		}
		if strings.HasPrefix(request, "PUT") {
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if answer, err := io.ReadAll(conn); len(answer) > 0 || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("%s: answered %q, %v", what, answer, err)
			}
		}
		conn.Close()
	}
	n.expect(404, "HEAD", "/null/ok/f", "")
	n.expect(201, "PUT", "/null/ok/f", "x")
}

// inProgress is how many requests are
func (n *node) inProgress() (total int) {
	for _, c := range n.srv.inProgress.status().Total {
		total += c
	}
	return total
}

// Tokens do what they do with real files
func TestYoloUploadToken(t *testing.T) {
	iss := testutil.NewIssuer(t)
	issuers := iss.WriteIssuers(tokenAudience, "/")
	n := newYoloNode(t, func(cfg *config.Config) {
		cfg.TokenIssuers, cfg.TokenCAPath, cfg.YoloTPCHosts = issuers, iss.CAFile, []string{"example.invalid"}
	})
	for _, tc := range []struct {
		scope, method, path, to string
		want                    int
	}{
		{"storage.read:/", "PUT", "/null/ok/f", "", 403},
		{"storage.modify:/data", "PUT", "/null/ok/f", "", 403},
		{"storage.create:/null", "PUT", "/null/ok/f", "", 201}, // one scope for every directory
		{"storage.create:/null", "PUT", "/null/rate50mb/f", "", 201},
		{"storage.create:/null", "PUT", "/null/ok/f", "", 403},
		{"storage.create:/null", "COPY", "/null/ok/f", "", 403}, // before it copies anything
		{"storage.create:/null", "PUT", "/null/ok/g", "", 201},
		{"storage.create:/null", "MOVE", "/null/ok/g", "/null/ok/f", 403},
		{"storage.create:/null", "MOVE", "/null/ok/g", "/null/ok/h", 201},
		{"storage.create:/null", "DELETE", "/null/ok/f", "", 403},
		{"storage.create:/null", "HEAD", "/null/ok/f", "", 200},
		{"storage.modify:/null/ok/", "PUT", "/null/ok/f", "", 204},
		{"storage.modify:/null/ok/", "MOVE", "/null/ok/f", "/null/rate50mb/f", 403},
		// A scope for a directory, and f is a file
		{"storage.modify:/null/ok/f/", "PUT", "/null/ok/f", "", 403},
		{"storage.modify:/null/ok/f/", "DELETE", "/null/ok/f", "", 403},
		{"storage.modify:/null/ok/f/", "PROPFIND", "/null/ok/f", "", 403},
		{"storage.modify:/null/ok/h storage.modify:/null/ok/d/", "MOVE", "/null/ok/h", "/null/ok/d", 403},
		{"storage.modify:/null/ok/d/", "MKCOL", "/null/ok/d", "", 201},
		{"storage.modify:/null/ok/d/", "PUT", "/null/ok/d/f", "", 201},
		{"storage.modify:/null/ok/d/", "DELETE", "/null/ok/d", "", 204},
	} {
		headers := append([]string{"Depth", "0"}, bearer(iss.Token(tokenAudience, tc.scope, map[string]interface{}{"sub": "alice"}))...)
		if tc.to != "" {
			headers = append(headers, "Destination", n.url(tc.to))
		} else if tc.method == "COPY" {
			headers = append(headers, "Source", "https://example.invalid/f")
		}
		if resp, text := n.do(tc.method, tc.path, "", headers...); resp.StatusCode != tc.want {
			t.Errorf("%s %s %s with %s: %d, want %d: %s", tc.method, tc.path, tc.to, tc.scope, resp.StatusCode, tc.want, text)
		}
	}
}

// Third-party copies to weed, which throws the files away
func TestYoloUploadPull(t *testing.T) {
	source := newNode(t, nil)
	source.write("/real", strings.Repeat("real data ", 300000))
	want, _ := source.read("/real")
	host := func() string { u, _ := url.Parse(source.ts.URL); return u.Hostname() }()
	n := newYoloNode(t, func(cfg *config.Config) {
		cfg.YoloTPCHosts = []string{host}
		cfg.TPCStallTimeout = 300 * time.Millisecond
	})
	pull := func(p string, headers ...string) (int, string) {
		return copyTPC(t, n, p, append([]string{"Source", source.url("/real"), "TransferHeaderAuthorization", "Basic " + b64([]byte(basicUser+":"+basicPass))}, headers...)...)
	}
	sum := []string{"Repr-Digest", "adler=:" + b64(adler(want)) + ":"}
	for _, headers := range [][]string{nil, sum, {"Overwrite", "T"}} {
		code, body := pull("/null/ok/d/copy", headers...)
		expectSuccess(t, code, body)
		n.uploaded("/null/ok/d/copy", want)
	}
	if code, _ := pull("/null/ok/d/copy", "Overwrite", "F"); code != 412 {
		t.Errorf("Overwrite: F: %d", code)
	}
	if code, _ := pull("/null/ok/d"); code != 405 {
		t.Errorf("onto a directory: %d", code)
	}
	if code, _ := pull("/null/fail507/copy"); code != 507 {
		t.Errorf("fail507: %d", code)
	}
	if code, _ := pull("/null/rat50mb/copy"); code != 400 {
		t.Errorf("rat50mb: %d", code)
	}
	for p, reason := range map[string]string{
		"/null/cut1mb/copy": "cut, as its name asks", "/null/stall1mb/copy": "stalled",
	} {
		code, body := pull(p)
		expectFailure(t, code, body, reason)
		n.expect(404, "HEAD", p, "")
	}
	code, body := pull("/null/badsum/copy", sum...)
	expectFailure(t, code, body, "checksum mismatch")
	n.expect(404, "HEAD", "/null/badsum/copy", "")
	code, body = copyTPC(t, n, "/null/ok/none", "Source", source.url("/none"))
	expectFailure(t, code, body, "GET")
	n.expect(404, "HEAD", "/null/ok/none", "")

	// Too large
	small := newYoloNode(t, func(cfg *config.Config) { cfg.YoloTPCHosts, cfg.YoloMaxSize = []string{host}, "1MB" })
	code, body = copyTPC(t, small, "/null/ok/copy", "Source", source.url("/real"), "TransferHeaderAuthorization", "Basic "+b64([]byte(basicUser+":"+basicPass)))
	expectFailure(t, code, body, "yolo.max_size")

	// Another weed pushes to it
	code, body = copyTPC(t, source, "/real", "Destination", n.url("/null/ok/pushed"), "TransferHeaderAuthorization", "Basic "+b64([]byte(basicUser+":"+basicPass)))
	expectSuccess(t, code, body)
	n.uploaded("/null/ok/pushed", want)
}

// Files are copied only from where the administrator lets them
func TestYoloPullHosts(t *testing.T) {
	asked := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked = true }))
	defer ts.Close()
	n := newYoloNode(t, func(cfg *config.Config) { cfg.YoloTPCHosts = []string{"example.org"} })
	resp, body := n.do("COPY", "/null/ok/f", "", "Source", ts.URL+"/x")
	if resp.StatusCode != 403 || !strings.Contains(body, "yolo.tpc_hosts does not list it") || asked {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
}
