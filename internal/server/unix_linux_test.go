//go:build linux

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/labkode/weed/internal/admin"
	"github.com/labkode/weed/internal/config"
	"github.com/labkode/weed/internal/fsuser"
	"github.com/labkode/weed/internal/logger"
	"github.com/labkode/weed/internal/metrics"
	"github.com/labkode/weed/internal/testutil"
	"golang.org/x/sys/unix"
)

// Run as root: make test-root, or go test -exec sudo -run 'UnixUsers|Worker' ./internal/server

// unixNode is a node with unix_users, whose accounts are alice, bob and carol (who
// is also in group 6100); alice authenticates with her password, the others with tokens
type unixNode struct {
	*node
	iss *testutil.Issuer

	mu       sync.Mutex
	accounts map[string]*fsuser.User
}

func newUnixNode(t *testing.T, mod func(cfg *config.Config)) *unixNode {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (make test-root)")
	}
	n := &unixNode{iss: testutil.NewIssuer(t), accounts: map[string]*fsuser.User{
		"alice": {Name: "alice", UID: 6001, GID: 6001, Groups: []int{6001}},
		"bob":   {Name: "bob", UID: 6002, GID: 6002, Groups: []int{6002}},
		"carol": {Name: "carol", UID: 6003, GID: 6003, Groups: []int{6003, 6100}},
	}}
	issuers := n.iss.WriteIssuers(tokenAudience, "/")
	n.node = newWorkerNode(t, func(cfg *config.Config, _ string) {
		cfg.TokenIssuers = issuers
		cfg.TokenCAPath = n.iss.CAFile
		if mod != nil {
			mod(cfg)
		}
	})
	n.srv.AuthStore.LookupUnixUser = func(name string) (*fsuser.User, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		if u, ok := n.accounts[name]; ok {
			return u, nil
		}
		return nil, errors.New("no such account")
	}
	// The users must be able to reach the exported directory
	for p := n.dir; p != os.TempDir() && p != "/"; p = filepath.Dir(p) {
		os.Chmod(p, 0755)
	}
	return n
}

// as returns the headers that authenticate as user
func (n *unixNode) as(user string) []string {
	if user == "alice" {
		return nil
	}
	return bearer(n.iss.Token(tokenAudience, "storage.read:/ storage.modify:/", map[string]interface{}{"sub": user}))
}

func (n *unixNode) local(p string) string { return filepath.Join(n.dir, filepath.FromSlash(p)) }

// setup creates a file, or a directory if p ends with a slash
func (n *unixNode) setup(p string, mode os.FileMode, uid, gid int) {
	if strings.HasSuffix(p, "/") {
		os.Mkdir(n.local(p), mode)
	} else {
		os.WriteFile(n.local(p), []byte(p), mode)
	}
	os.Chmod(n.local(p), mode)
	os.Chown(n.local(p), uid, gid)
}

func (n *unixNode) owner(p string) [2]int {
	n.t.Helper()
	fi, err := os.Stat(n.local(p))
	if err != nil {
		n.t.Fatalf("%s: %v", p, err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return [2]int{int(st.Uid), int(st.Gid)}
}

// workers returns the worker processes of this process by account, as ps shows them
func workers(t *testing.T) map[string][]int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string][]int)
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || procStatus(pid)["PPid"] != strconv.Itoa(os.Getpid()) {
			continue
		}
		cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		args := strings.Split(strings.TrimSuffix(string(cmdline), "\x00"), "\x00")
		if len(args) == 3 && args[0] == "weed" && args[1] == "worker" {
			out[args[2]] = append(out[args[2]], pid)
		}
	}
	return out
}

// workerOf returns the pid of the only worker of an account
func workerOf(t *testing.T, name string) int {
	t.Helper()
	pids := workers(t)[name]
	if len(pids) != 1 {
		t.Fatalf("workers of %s: %v", name, pids)
	}
	return pids[0]
}

func procStatus(pid int) map[string]string {
	status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	fields := make(map[string]string)
	for _, line := range strings.Split(string(status), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			fields[k] = strings.TrimSpace(v)
		}
	}
	return fields
}

func TestUnixUsers(t *testing.T) {
	n := newUnixNode(t, nil)
	n.setup("/alice/", 0755, 6001, 6001)
	n.setup("/alice/private", 0600, 6001, 6001)
	n.setup("/alice/public", 0644, 6001, 6001)
	n.setup("/shared/", 0775, 6002, 6100)
	n.setup("/shared/bobs", 0644, 6002, 6100)
	n.setup("/shared/team", 0640, 6002, 6100)

	for _, c := range []struct {
		user, method, path string
		headers            []string
		want               int
	}{
		{"alice", "PUT", "/alice/new", nil, 201},
		{"alice", "MKCOL", "/alice/dir", nil, 201},
		{"alice", "COPY", "/alice/public", []string{"Destination", "/webdav/alice/copy"}, 201},
		{"bob", "GET", "/alice/public", nil, 200},
		{"bob", "GET", "/alice/private", nil, 403},
		{"bob", "PUT", "/alice/x", nil, 403},
		{"bob", "MKCOL", "/alice/d", nil, 403},
		{"bob", "DELETE", "/alice/public", nil, 403},
		{"bob", "MOVE", "/alice/public", []string{"Destination", "/webdav/shared/moved"}, 403},
		{"carol", "GET", "/shared/team", nil, 200}, // through a supplementary group
		{"alice", "GET", "/shared/team", nil, 403},
		{"carol", "PUT", "/shared/new", nil, 201},     // group-writable directory
		{"carol", "PUT", "/shared/bobs", nil, 403},    // ...but bob's file is not writable by carol
		{"mallory", "GET", "/alice/public", nil, 403}, // no account
		// A lock would keep the owner from writing
		{"bob", "LOCK", "/alice/public", nil, 403},
		{"bob", "LOCK", "/alice/", nil, 403},
		{"carol", "LOCK", "/shared/", nil, 200},
		{"alice", "LOCK", "/alice/public", nil, 200},
	} {
		headers := append(c.headers, n.as(c.user)...)
		body := ""
		switch c.method {
		case "PUT":
			body = c.user + "'s data"
		case "LOCK":
			body = `<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`
		}
		if resp, msg := n.do(c.method, c.path, body, headers...); resp.StatusCode != c.want {
			t.Errorf("%s: %s %s = %d %q, want %d", c.user, c.method, c.path, resp.StatusCode, msg, c.want)
		}
	}
	for p, want := range map[string][2]int{
		"/alice/new": {6001, 6001}, "/alice/dir": {6001, 6001}, "/alice/copy": {6001, 6001},
		"/shared/new": {6003, 6003}, "/shared/bobs": {6002, 6100},
	} {
		if got := n.owner(p); got != want {
			t.Errorf("%s owned by %v, want %v", p, got, want)
		}
	}
	if content, _ := n.read("/shared/bobs"); content != "/shared/bobs" {
		t.Errorf("bob's file replaced: %q", content)
	}

	if _, body := n.do("GET", n.ts.URL+"/proc/whoami", ""); !strings.Contains(body, "Unix Account: alice (uid 6001") {
		t.Errorf("whoami: %q", body)
	}

	// Macaroons are minted by the front process, which has the secret, and act as
	// the account they were minted for
	macaroon, _ := n.mint("/alice/", `{"caveats": ["activity:DOWNLOAD,LIST"]}`)
	if code := n.status("GET", "/alice/private", "", bearer(macaroon)...); code != 200 {
		t.Errorf("GET with alice's macaroon: %d", code)
	}

	// Third-party copies access the local file as the user too
	remote := newNode(t, nil)
	remote.write("/f", "remote data")
	remoteAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(basicUser+":"+basicPass))
	code, body := copyTPC(t, n.node, "/alice/pulled", "Source", remote.url("/f"), "TransferHeaderAuthorization", remoteAuth)
	expectSuccess(t, code, body)
	if got := n.owner("/alice/pulled"); got != [2]int{6001, 6001} {
		t.Errorf("pulled file owned by %v", got)
	}
	code, body = copyTPC(t, n.node, "/alice/stolen", append([]string{"Source", remote.url("/f"), "TransferHeaderAuthorization", remoteAuth}, n.as("bob")...)...)
	expectFailure(t, code, body, "permission denied")

	code, body = copyTPC(t, n.node, "/alice/private", "Destination", remote.url("/pushed"), "TransferHeaderAuthorization", remoteAuth)
	expectSuccess(t, code, body)
	if content, _ := remote.read("/pushed"); content != "/alice/private" {
		t.Errorf("pushed %q", content)
	}
	code, body = copyTPC(t, n.node, "/alice/private", append([]string{"Destination", remote.url("/leaked"), "TransferHeaderAuthorization", remoteAuth}, n.as("bob")...)...)
	expectFailure(t, code, body, "permission denied")
	if _, ok := remote.read("/leaked"); ok {
		t.Error("bob pushed alice's private file")
	}
}

// What each account's worker reports is counted as the account's
// (server.metrics_by_account)
func TestWorkerMetricsByAccount(t *testing.T) {
	t.Cleanup(func() { metrics.ByAccount(false) })
	n := newUnixNode(t, func(cfg *config.Config) { cfg.MetricsByAccount = true })
	n.setup("/alice/", 0755, 6001, 6001)
	n.setup("/shared/", 0775, 6002, 6100)
	remote := newNode(t, nil)
	remote.write("/f", "remote data")
	remoteAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(basicUser+":"+basicPass))

	n.status("PUT", "/alice/f", strings.Repeat("x", 1000))
	n.status("PUT", "/shared/f", strings.Repeat("x", 300), n.as("carol")...)
	code, body := copyTPC(t, n.node, "/shared/pulled", append([]string{"Source", remote.url("/f"), "TransferHeaderAuthorization", remoteAuth}, n.as("bob")...)...)
	expectSuccess(t, code, body)
	if code := n.status("GET", "/alice/f", "", n.as("mallory")...); code != 403 { // who has no account
		t.Errorf("GET as mallory: %d", code)
	}
	eventually(t, "the transfers to be counted", func() bool {
		return metrics.UploadBytes.GetFor("alice") == 1000 && metrics.UploadBytes.GetFor("carol") == 300 &&
			metrics.TPCTransfers.GetFor("bob", "pull", "success") == 1
	})
	if a, b := metrics.UploadBytes.GetFor("bob"), metrics.TPCBytes.GetFor("bob", "pull"); a != 0 || b != 11 {
		t.Errorf("bob uploaded %d bytes, and copied %d", a, b)
	}
	if got := metrics.HTTPRequests.GetFor("", "GET", "403"); got != 1 {
		t.Errorf("%d requests of no account", got)
	}
	if body := scrape(t, n.node); !strings.Contains(body, `weed_tpc_bytes_total{mode="pull",account="bob"} 11`) || strings.Contains(body, "mallory") {
		t.Errorf("metrics:\n%s", grepLines(body, "account="))
	}
}

// Each account's requests are served by a process of its own, which runs as the
// account and with no privileges
func TestWorkerProcesses(t *testing.T) {
	n := newUnixNode(t, nil)
	n.setup("/alice/", 0755, 6001, 6001)
	n.setup("/shared/", 0775, 6002, 6100)
	n.setup("/shared/bobs", 0644, 6002, 6100)

	uploaded := metrics.UploadBytes.Get()
	if code := n.status("PUT", "/alice/f", strings.Repeat("x", 1000)); code != 201 {
		t.Fatalf("PUT as alice: %d", code)
	}
	if code := n.status("PROPFIND", "/shared/", "", append(n.as("carol"), "Depth", "1")...); code != 207 {
		t.Fatalf("PROPFIND as carol: %d", code)
	}
	for _, u := range []*fsuser.User{n.accounts["alice"], n.accounts["carol"]} {
		status := procStatus(workerOf(t, u.Name))
		id := strconv.Itoa(u.UID)
		gid := strconv.Itoa(u.GID)
		if got := strings.Fields(status["Uid"]); !slices.Equal(got, []string{id, id, id, id}) {
			t.Errorf("%s: uids %v", u.Name, got)
		}
		if got := strings.Fields(status["Gid"]); !slices.Equal(got, []string{gid, gid, gid, gid}) {
			t.Errorf("%s: gids %v", u.Name, got)
		}
		var want []string
		for _, g := range u.Groups {
			want = append(want, strconv.Itoa(g))
		}
		if got := strings.Fields(status["Groups"]); !slices.Equal(got, want) {
			t.Errorf("%s: groups %v, want %v", u.Name, got, want)
		}
		for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
			if status[set] != "0000000000000000" {
				t.Errorf("%s: %s %s", u.Name, set, status[set])
			}
		}
		if status["NoNewPrivs"] != "1" || status["Name"] != "weed" {
			t.Errorf("%s: no_new_privs %s, name %q", u.Name, status["NoNewPrivs"], status["Name"])
		}
		// None of weed's environment, which may hold secrets
		environ, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", workerOf(t, u.Name)))
		if err != nil {
			t.Errorf("cannot read the environment of %s's worker (needs CAP_SYS_PTRACE): %v", u.Name, err)
		}
		for _, v := range strings.Split(strings.TrimSuffix(string(environ), "\x00"), "\x00") {
			if k, _, _ := strings.Cut(v, "="); !slices.Contains([]string{"PATH", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR", "GODEBUG", "GOGC", "GOMAXPROCS", "GOMEMLIMIT", "GOTRACEBACK"}, k) {
				t.Errorf("%s: environment has %q", u.Name, k)
			}
		}
	}

	// Workers report their metrics to the front process
	eventually(t, "the upload to be counted", func() bool { return metrics.UploadBytes.Get()-uploaded == 1000 })

	// Clients cannot state what the front process states to workers: bob may create
	// files but not replace them, whatever he claims
	createOnly := bearer(n.iss.Token(tokenAudience, "storage.read:/ storage.create:/", map[string]interface{}{"sub": "bob"}))
	forged := append(createOnly, "X-Weed-Identity", `{"username":"bob","method":"token"}`)
	if code := n.status("PUT", "/shared/bobs", "replaced", forged...); code != 403 {
		t.Errorf("replacing with a forged identity: %d", code)
	}
	// ... nor delete it with a scope naming a directory of that name
	dirOnly := bearer(n.iss.Token(tokenAudience, "storage.modify:/shared/bobs/", map[string]interface{}{"sub": "bob"}))
	if code := n.status("DELETE", "/shared/bobs", "", dirOnly...); code != 403 {
		t.Errorf("deleting a file with a directory scope: %d", code)
	}
	if content, _ := n.read("/shared/bobs"); content != "/shared/bobs" {
		t.Errorf("bob's file replaced: %q", content)
	}
	if code := n.status("PUT", "/shared/bobs-new", "new", forged...); code != 201 {
		t.Errorf("creating: %d", code)
	}

	// Workers check that they run as their account with no privileges, and refuse to
	// serve otherwise: here as root, which fsuser.Lookup would not return
	n.mu.Lock()
	n.accounts["toor"] = &fsuser.User{Name: "toor", UID: 0, GID: 0, Groups: []int{0}}
	n.mu.Unlock()
	if code := n.status("GET", "/alice/f", "", n.as("toor")...); code != 503 {
		t.Errorf("worker running as root: %d", code)
	}
}

// lockedBuffer is a bytes.Buffer that the worker log relay can write to while the
// test reads it
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Workers log at weed's level, and weed logs their records as theirs, with the IDs
// of the requests they serve
func TestWorkerLogs(t *testing.T) {
	var out lockedBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(logger.NewHandler(&out, logger.FormatJSON, slog.LevelDebug)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	n := newUnixNode(t, func(cfg *config.Config) { cfg.LogLevel = "debug" })
	n.setup("/alice/", 0755, 6001, 6001)

	if code := n.status("PUT", "/alice/logged", "data", n.as("alice")...); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	pid := workerOf(t, "alice")
	type record struct {
		Msg       string `json:"msg"`
		Level     string `json:"level"`
		RequestID string `json:"request_id"`
		Path      string `json:"path"`
		Worker    *struct {
			User string `json:"user"`
			PID  int    `json:"pid"`
		} `json:"worker"`
	}
	// find returns the first record with msg, of user's worker if user is set
	find := func(msg, user string) *record {
		for _, line := range strings.Split(out.String(), "\n") {
			var r record
			if json.Unmarshal([]byte(line), &r) == nil && r.Msg == msg && (user == "" || r.Worker != nil && r.Worker.User == user) {
				return &r
			}
		}
		return nil
	}
	eventually(t, "the worker's record of the upload", func() bool { return find("stored an upload", "") != nil })
	stored, request := find("stored an upload", ""), find("request", "")
	if stored.Level != "DEBUG" || stored.Path != "/webdav/alice/logged" || stored.Worker == nil ||
		stored.Worker.User != "alice" || stored.Worker.PID != pid {
		t.Errorf("worker record %+v (worker pid %d)", stored, pid)
	}
	if request == nil || request.Worker != nil || stored.RequestID == "" || stored.RequestID != request.RequestID {
		t.Errorf("worker record with request ID %q, access log %+v", stored.RequestID, request)
	}
	if started := find("started a worker", "alice"); started == nil || started.Worker.PID != pid {
		t.Errorf("start of the worker: %+v", started)
	}
}

func TestWorkerLifecycle(t *testing.T) {
	n := newUnixNode(t, nil)
	n.setup("/alice/", 0755, 6001, 6001)
	n.setup("/shared/", 0775, 6002, 6100)
	n.setup("/shared/team", 0640, 6002, 6100)
	get := func(user, p string) int { return n.status("GET", p, "", n.as(user)...) }

	// A worker that dies is replaced on the next request
	if code := n.status("PUT", "/alice/f", "data"); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	pid := workerOf(t, "alice")
	failed := metrics.WorkerExits.Get("failed")
	syscall.Kill(pid, syscall.SIGKILL)
	eventually(t, "the failure to be noticed", func() bool { return metrics.WorkerExits.Get("failed") == failed+1 })
	if code := get("alice", "/alice/f"); code != 200 {
		t.Errorf("GET after the worker died: %d", code)
	}
	if workerOf(t, "alice") == pid {
		t.Error("the killed worker is still there")
	}

	// SIGHUP is for the front process (pkill -HUP weed reaches workers too)
	pid = workerOf(t, "alice")
	syscall.Kill(pid, syscall.SIGHUP)
	time.Sleep(50 * time.Millisecond)
	if code := get("alice", "/alice/f"); code != 200 || workerOf(t, "alice") != pid {
		t.Errorf("after SIGHUP: %d", code)
	}

	// Reloading keeps the workers (and the locks they hold)
	if code := get("carol", "/shared/team"); code != 200 {
		t.Fatalf("carol: %d", code)
	}
	pid = workerOf(t, "carol")
	n.srv.Reload()
	if code := get("carol", "/shared/team"); code != 200 || workerOf(t, "carol") != pid {
		t.Errorf("after reloading: %d", code)
	}

	// An account that changed gets a new worker once it is looked up again (after a
	// minute, or a reload): carol has left group 6100
	pid = workerOf(t, "carol")
	n.mu.Lock()
	n.accounts["carol"] = &fsuser.User{Name: "carol", UID: 6003, GID: 6003, Groups: []int{6003}}
	n.mu.Unlock()
	n.srv.AuthStore.ForgetUnixUsers()
	if code := get("carol", "/shared/team"); code != 403 {
		t.Errorf("carol after leaving the group: %d", code)
	}
	eventually(t, "carol's worker to be replaced", func() bool {
		pids := workers(t)["carol"]
		return len(pids) == 1 && pids[0] != pid
	})
	if groups := procStatus(workerOf(t, "carol"))["Groups"]; groups != "6003" {
		t.Errorf("carol's new worker is in groups %q", groups)
	}
}

func TestWorkerIdleTimeout(t *testing.T) {
	n := newUnixNode(t, func(cfg *config.Config) { cfg.WorkerIdleTimeout = 200 * time.Millisecond })
	n.setup("/alice/", 0755, 6001, 6001)
	if code := n.status("PUT", "/alice/f", "data"); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	eventually(t, "the idle worker to stop", func() bool { return len(workers(t)["alice"]) == 0 })
	if code := n.status("GET", "/alice/f", ""); code != 200 {
		t.Errorf("GET after the worker stopped: %d", code)
	}
}

func TestMaxWorkers(t *testing.T) {
	n := newUnixNode(t, func(cfg *config.Config) { cfg.MaxWorkers = 1 })
	n.setup("/alice/", 0755, 6001, 6001)

	// alice keeps her worker busy with an upload she is still sending
	body, send := io.Pipe()
	req, _ := http.NewRequest("PUT", n.url("/alice/slow"), body)
	req.SetBasicAuth(basicUser, basicPass)
	req.ContentLength = 10
	done := make(chan int, 1)
	go func() {
		resp, err := n.ts.Client().Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	send.Write([]byte("12345"))
	eventually(t, "alice's worker", func() bool { return len(workers(t)["alice"]) == 1 })

	propfind := func() int { return n.status("PROPFIND", "/", "", append(n.as("bob"), "Depth", "0")...) }
	if code := propfind(); code != 503 {
		t.Errorf("bob while alice's worker is busy: %d", code)
	}
	send.Write([]byte("67890"))
	send.Close()
	if code := <-done; code != 201 {
		t.Errorf("alice's upload: %d", code)
	}
	// alice's worker is idle now, and makes room
	if code := propfind(); code != 207 {
		t.Errorf("bob once alice's worker is idle: %d", code)
	}
	eventually(t, "alice's worker to stop", func() bool { return len(workers(t)["alice"]) == 0 })
}

// A worker takes unix_users.max_requests at once; other accounts are not affected
func TestMaxRequests(t *testing.T) {
	n := newUnixNode(t, func(cfg *config.Config) { cfg.WorkerMaxRequests = 1 })
	n.setup("/alice/", 0755, 6001, 6001)
	n.setup("/bob/", 0755, 6002, 6002)

	body, send := io.Pipe()
	req, _ := http.NewRequest("PUT", n.url("/alice/slow"), body)
	req.SetBasicAuth(basicUser, basicPass)
	req.ContentLength = 10
	done := make(chan int, 1)
	go func() {
		resp, err := n.ts.Client().Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	send.Write([]byte("12345"))
	eventually(t, "alice's worker", func() bool { return len(workers(t)["alice"]) == 1 })

	resp, _ := n.do("PROPFIND", "/alice/", "", "Depth", "0")
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" {
		t.Errorf("alice beyond max_requests: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if code := n.status("PROPFIND", "/bob/", "", append(n.as("bob"), "Depth", "0")...); code != 207 {
		t.Errorf("bob meanwhile: %d", code)
	}
	send.Write([]byte("67890"))
	send.Close()
	if code := <-done; code != 201 {
		t.Errorf("alice's upload: %d", code)
	}
	if code := n.status("PROPFIND", "/alice/", "", "Depth", "0"); code != 207 {
		t.Errorf("alice once her upload is done: %d", code)
	}
}

// A worker that is replaced finishes its requests in progress, then stops
func TestWorkerReplacedDuringRequest(t *testing.T) {
	n := newUnixNode(t, nil)
	n.setup("/alice/", 0755, 6001, 6001)
	body, send := io.Pipe()
	req, _ := http.NewRequest("PUT", n.url("/alice/slow"), body)
	req.SetBasicAuth(basicUser, basicPass)
	req.ContentLength = 10
	done := make(chan int, 1)
	go func() {
		resp, err := n.ts.Client().Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	send.Write([]byte("12345"))
	eventually(t, "alice's worker", func() bool { return len(workers(t)["alice"]) == 1 })
	pid := workerOf(t, "alice")

	// alice joins a group, so her next request goes to a new worker
	n.mu.Lock()
	n.accounts["alice"] = &fsuser.User{Name: "alice", UID: 6001, GID: 6001, Groups: []int{6001, 6100}}
	n.mu.Unlock()
	n.srv.AuthStore.ForgetUnixUsers()
	if code := n.status("PROPFIND", "/alice/", "", "Depth", "0"); code != 207 {
		t.Errorf("PROPFIND as alice: %d", code)
	}
	// /status shows both: the replaced worker, finishing the upload, and the new one
	w := httptest.NewRecorder()
	n.srv.MetricsHandler().ServeHTTP(w, httptest.NewRequest("GET", "/status", nil))
	var st status
	json.Unmarshal(w.Body.Bytes(), &st)
	if len(st.Workers) != 2 {
		t.Fatalf("/status workers: %+v", st.Workers)
	}
	for _, wk := range st.Workers {
		replaced := wk.PID == pid
		if wk.Account != "alice" || wk.UID != 6001 || wk.Retired != replaced || wk.Requests != map[bool]int{true: 1, false: 0}[replaced] ||
			time.Since(wk.Started) > time.Minute {
			t.Errorf("/status worker %+v (replaced %v)", wk, replaced)
		}
	}
	send.Write([]byte("67890"))
	send.Close()
	if code := <-done; code != 201 {
		t.Errorf("upload across the replacement: %d", code)
	}
	if content, _ := n.read("/alice/slow"); content != "1234567890" {
		t.Errorf("stored %q", content)
	}
	eventually(t, "the replaced worker to stop", func() bool {
		return !slices.Contains(workers(t)["alice"], pid)
	})
}

// TestWorkerCgroups rearranges the cgroup it runs in, as a service manager delegating a
// cgroup to weed would: make test-cgroups runs it in one of its own (systemd-run)
func TestWorkerCgroups(t *testing.T) {
	if os.Getenv("WEED_TEST_CGROUPS") == "" {
		t.Skip("rearranges the cgroup it runs in: make test-cgroups gives it one of its own")
	}
	cgroupOf := func(pid int) string {
		data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
		return strings.TrimSpace(strings.TrimPrefix(string(data), "0::"))
	}
	own := cgroupOf(os.Getpid())
	parent := filepath.Join("/sys/fs/cgroup", own)
	// Controllers can only be enabled below a cgroup without processes
	os.Mkdir(filepath.Join(parent, "init"), 0755)
	procs, _ := os.ReadFile(filepath.Join(parent, "cgroup.procs"))
	for _, pid := range strings.Fields(string(procs)) {
		os.WriteFile(filepath.Join(parent, "init", "cgroup.procs"), []byte(pid), 0)
	}
	if err := os.WriteFile(filepath.Join(parent, "cgroup.subtree_control"), []byte("+memory +pids"), 0); err != nil {
		t.Fatal(err)
	}
	delegated := filepath.Join(parent, "weed")
	os.Mkdir(delegated, 0755)
	if err := os.WriteFile(filepath.Join(delegated, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0); err != nil {
		t.Fatal(err)
	}

	// weed check leaves the cgroups alone: controllers enabled in weed's cgroup would
	// keep systemd from starting weed in it after ExecStartPre=weed check
	cfg := config.Default()
	cfg.Directory, cfg.WorkerCgroupLimits = t.TempDir(), []string{"pids.max=64"}
	if err := New(cfg).Check(); err != nil {
		t.Fatalf("check: %v", err)
	}
	subtree, _ := os.ReadFile(filepath.Join(delegated, "cgroup.subtree_control"))
	if got := cgroupOf(os.Getpid()); got != filepath.Join(own, "weed") || strings.TrimSpace(string(subtree)) != "" {
		t.Fatalf("after weed check, weed is in %s, with controllers %q enabled below", got, subtree)
	}

	var logs lockedBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(logger.NewHandler(&logs, logger.FormatJSON, slog.LevelInfo)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	limitsFile := filepath.Join(t.TempDir(), "limits.json")
	os.WriteFile(limitsFile, []byte(`[{"user": "alice", "cgroup_limits": ["memory.max=128M"]}]`), 0644)
	n := newUnixNode(t, func(cfg *config.Config) {
		cfg.WorkerCgroupLimits = []string{"pids.max=64", "memory.max=256M"}
		cfg.LimitsFile = limitsFile
		cfg.WorkerIdleTimeout = 2 * time.Second
	})
	n.setup("/alice/", 0755, 6001, 6001)
	n.setup("/bob/", 0755, 6002, 6002)
	if code := n.status("PUT", "/alice/f", "data"); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	if code := n.status("PUT", "/bob/f", "data", n.as("bob")...); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	if got, want := cgroupOf(os.Getpid()), filepath.Join(own, "weed", "main"); got != want {
		t.Errorf("weed is in %s, want %s", got, want)
	}
	if got, want := cgroupOf(workerOf(t, "alice")), filepath.Join(own, "weed", "worker-alice"); got != want {
		t.Errorf("alice's worker is in %s, want %s", got, want)
	}
	dir := filepath.Join(delegated, "worker-alice")
	limits := func(account string, want map[string]string) {
		t.Helper()
		for file, want := range want {
			if got, _ := os.ReadFile(filepath.Join(delegated, "worker-"+account, file)); strings.TrimSpace(string(got)) != want {
				t.Errorf("%s of %s = %q, want %s", file, account, got, want)
			}
		}
	}
	// The limits file prevails, file by file
	limits("alice", map[string]string{"pids.max": "64", "memory.max": "134217728"})
	limits("bob", map[string]string{"pids.max": "64", "memory.max": "268435456"})
	// and the Go runtime keeps below 90% of memory.max
	goLimit := func(want int) {
		t.Helper()
		eventually(t, fmt.Sprintf("alice's worker to set its Go memory limit to %d", want), func() bool {
			for _, line := range strings.Split(logs.String(), "\n") {
				var r struct {
					Msg           string `json:"msg"`
					GoMemoryLimit int    `json:"go_memory_limit"`
					Worker        struct {
						User string `json:"user"`
					} `json:"worker"`
				}
				if json.Unmarshal([]byte(line), &r) == nil && r.Msg == "set the Go memory limit from the cgroup's" &&
					r.GoMemoryLimit == want && r.Worker.User == "alice" {
					return true
				}
			}
			return false
		})
	}
	goLimit(134217728 / 10 * 9)

	// A reload writes the limits of the accounts that have workers, which those
	// workers apply to the Go runtime
	os.WriteFile(limitsFile, []byte(`[{"user": "alice", "cgroup_limits": ["memory.max=200M"]}]`), 0644)
	n.srv.Reload()
	limits("alice", map[string]string{"memory.max": "209715200"})
	goLimit(209715200 / 10 * 9)
	if workerOf(t, "alice") == 0 {
		t.Fatal("no worker")
	}
	// The cgroup goes with the worker
	eventually(t, "the cgroup to be removed", func() bool {
		_, err := os.Stat(dir)
		return errors.Is(err, os.ErrNotExist)
	})
}

// tpc.max_transfers bounds the third-party copies of all accounts together
func TestWorkersShareTPCLimit(t *testing.T) {
	n := newUnixNode(t, func(cfg *config.Config) { cfg.TPCMaxTransfers = 1 })
	n.setup("/alice/", 0755, 6001, 6001)
	n.setup("/bob/", 0755, 6002, 6002)
	// The first copy hangs until released, others complete at once
	var requests atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			close(started)
			<-release
		}
		io.WriteString(w, "data")
	}))
	defer src.Close()

	done := make(chan int, 1)
	go func() {
		code, _ := copyTPC(t, n.node, "/alice/f", "Source", src.URL+"/f")
		done <- code
	}()
	<-started
	if code, body := copyTPC(t, n.node, "/bob/f", append([]string{"Source", src.URL + "/f"}, n.as("bob")...)...); code != 503 {
		t.Errorf("bob's copy while alice's runs: %d %q", code, body)
	}
	close(release)
	if code := <-done; code != 202 {
		t.Errorf("alice's copy: %d", code)
	}
}

// weed may run as an unprivileged account with only CAP_SETUID, CAP_SETGID and
// CAP_KILL, as systemd's AmbientCapabilities= gives them; its workers must not inherit
// them
func TestWorkersOfUnprivilegedFront(t *testing.T) {
	if os.Getenv("WEED_TEST_FRONT") == "" {
		if os.Geteuid() != 0 {
			t.Skip("needs root (make test-root)")
		}
		// Run this test again as uid 6009 with those capabilities
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestWorkersOfUnprivilegedFront$", "-test.v")
		cmd.Env = append(os.Environ(), "WEED_TEST_FRONT=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential:  &syscall.Credential{Uid: 6009, Gid: 6009, Groups: []uint32{6009}},
			AmbientCaps: []uintptr{unix.CAP_SETUID, unix.CAP_SETGID, unix.CAP_KILL},
		}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestWorkersOfUnprivilegedFront") {
			t.Fatalf("as uid 6009: %v\n%s", err, out)
		}
		return
	}

	if status := procStatus(os.Getpid()); status["Uid"] != "6009\t6009\t6009\t6009" || status["CapAmb"] != "00000000000000e0" {
		t.Fatalf("not running as intended: uid %q, ambient capabilities %q", status["Uid"], status["CapAmb"])
	}
	n := newWorkerNode(t, nil)
	n.srv.AuthStore.LookupUnixUser = func(name string) (*fsuser.User, error) {
		return &fsuser.User{Name: "alice", UID: 6001, GID: 6001, Groups: []int{6001}}, nil
	}
	for p := n.dir; p != os.TempDir() && p != "/"; p = filepath.Dir(p) {
		os.Chmod(p, 0755)
	}
	os.Chmod(n.dir, 0777)
	if code := n.status("PUT", "/f", "data"); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	fi, err := os.Stat(filepath.Join(n.dir, "f"))
	if err != nil || fi.Sys().(*syscall.Stat_t).Uid != 6001 {
		t.Fatalf("file not created by alice's worker: %v", err)
	}
	status := procStatus(workerOf(t, "alice"))
	for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		if status[set] != "0000000000000000" {
			t.Errorf("alice's worker has capabilities: %s %s", set, status[set])
		}
	}
}

// Without the privileges to start workers, weed does not start, and says what it
// needs (once)
func TestUnprivilegedFront(t *testing.T) {
	if os.Getenv("WEED_TEST_FRONT") == "" {
		if os.Geteuid() != 0 {
			t.Skip("needs root (make test-root)")
		}
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestUnprivilegedFront$", "-test.v")
		cmd.Env = append(os.Environ(), "WEED_TEST_FRONT=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 6009, Gid: 6009, Groups: []uint32{6009}}}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestUnprivilegedFront") {
			t.Fatalf("as uid 6009: %v\n%s", err, out)
		}
		return
	}
	err := New(&config.Config{Directory: t.TempDir()}).Initialize()
	if err == nil || strings.Count(err.Error(), "weed must run as root, or with the capabilities CAP_SETUID, CAP_SETGID and CAP_KILL") != 1 {
		t.Errorf("starting without privileges: %v", err)
	}
}

// Workers verify TPC endpoints with the CAs as they are after a reload
func TestWorkersReloadTPCCAs(t *testing.T) {
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "4")
		io.WriteString(w, "data")
	}))
	defer src.Close()
	caFile := writePEM(t, testutil.NewCA(t, testutil.Name(t, "CN=Unrelated")).Cert.Raw)
	// The users read the CAs
	for p := caFile; p != os.TempDir() && p != "/"; p = filepath.Dir(p) {
		os.Chmod(p, 0755)
	}
	os.Chmod(caFile, 0644)

	n := newUnixNode(t, func(cfg *config.Config) { cfg.TPCCAPath = caFile })
	n.setup("/alice/", 0755, 6001, 6001)
	code, body := copyTPC(t, n.node, "/alice/a", "Source", src.URL+"/f")
	expectFailure(t, code, body, "certificate")
	pid := workerOf(t, "alice")

	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: src.Certificate().Raw}), 0644)
	n.srv.Reload()
	eventually(t, "the worker to reload", func() bool {
		code, body = copyTPC(t, n.node, "/alice/b", "Source", src.URL+"/f")
		return code == 202 && finalLine(body) == "success: Created"
	})
	if workerOf(t, "alice") != pid {
		t.Error("the worker was replaced")
	}
}

// BenchmarkWorkers compares serving files directly with handing requests to a worker:
//
//	WEED_BENCH_MIB=1024 go test -exec sudo ./internal/server -run '^$' -bench Workers -benchtime 3x
func BenchmarkWorkers(b *testing.B) {
	size := benchSize(b)
	for _, mode := range []string{"direct", "worker"} {
		var n *node
		if mode == "worker" {
			if os.Geteuid() != 0 {
				b.Skip("needs root")
			}
			n = newWorkerNode(b, nil)
			n.srv.AuthStore.LookupUnixUser = func(string) (*fsuser.User, error) {
				return &fsuser.User{Name: "alice", UID: 6001, GID: 6001, Groups: []int{6001}}, nil
			}
			for p := n.dir; p != os.TempDir() && p != "/"; p = filepath.Dir(p) {
				os.Chmod(p, 0755)
			}
			os.Chmod(n.dir, 0777) // alice writes
		} else {
			n = newNode(b, nil)
		}
		f, _ := os.Create(n.dir + "/f")
		io.Copy(f, &patternReader{n: size})
		f.Close()
		os.Chmod(n.dir+"/f", 0644)
		b.Run(mode+"/PUT", func(b *testing.B) {
			b.SetBytes(size)
			for b.Loop() {
				req, _ := http.NewRequest("PUT", n.url("/put"), &patternReader{n: size})
				req.ContentLength = size
				req.SetBasicAuth(basicUser, basicPass)
				send(b, n.ts.Client(), req, 201, 204)
			}
		})
		b.Run(mode+"/GET", func(b *testing.B) {
			b.SetBytes(size)
			for b.Loop() {
				req, _ := http.NewRequest("GET", n.url("/f"), nil)
				req.SetBasicAuth(basicUser, basicPass)
				send(b, n.ts.Client(), req, 200)
			}
		})
	}
}

// Credentials that map to an account that cannot be used get 403, and the request's
// record names that account
func TestUnusableAccountLogged(t *testing.T) {
	n := newUnixNode(t, nil)
	log := captureLog(t)
	if code := n.status("PROPFIND", "/", "", append(n.as("dave"), "Depth", "0")...); code != 403 {
		t.Errorf("token of an unknown account: %d", code)
	}
	if records := grepLines(log.String(), "msg=request "); !strings.Contains(records, " user=dave ") {
		t.Errorf("logged as:\n%s", records)
	}
}

// Anonymous requests access files as the Unix account nobody
func TestAnonymousIsNobody(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (make test-root)")
	}
	nobody, err := fsuser.Lookup("nobody")
	if err != nil {
		t.Skip(err)
	}
	n := newWorkerNode(t, func(cfg *config.Config, _ string) { cfg.Anonymous, cfg.Address = true, "127.0.0.1" })
	for p := n.dir; p != os.TempDir() && p != "/"; p = filepath.Dir(p) {
		os.Chmod(p, 0755)
	}
	os.Mkdir(filepath.Join(n.dir, "open"), 0777)
	os.Chmod(filepath.Join(n.dir, "open"), 0777)
	anonymous := []string{"Authorization", "none"}
	if code := n.status("PUT", "/open/f", "data", anonymous...); code != 201 {
		t.Fatalf("anonymous PUT: %d", code)
	}
	fi, err := os.Stat(filepath.Join(n.dir, "open", "f"))
	if err != nil || fi.Sys().(*syscall.Stat_t).Uid != uint32(nobody.UID) {
		t.Errorf("anonymous upload: %v, %+v", err, fi)
	}
	if code := n.status("PUT", "/f", "data", anonymous...); code != 403 {
		t.Errorf("anonymous PUT where nobody cannot write: %d", code)
	}
	if _, body := n.do("GET", n.ts.URL+"/proc/whoami", "", anonymous...); !strings.Contains(body, "Username: nobody") {
		t.Errorf("whoami: %s", body)
	}
}

// A relative server.dir (the default is ".") is the same directory for the workers,
// which do not run in weed's working directory
func TestRelativeDirectory(t *testing.T) {
	n := newUnixNode(t, func(cfg *config.Config) {
		t.Chdir(filepath.Dir(cfg.Directory))
		cfg.Directory = filepath.Base(cfg.Directory)
	})
	n.setup("/alice/", 0755, 6001, 6001)
	if code := n.status("PUT", "/alice/f", "data"); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	if content, _ := n.read("/alice/f"); content != "data" {
		t.Errorf("stored %q", content)
	}
}

// A ban stops the worker processes of the user at once, aborting its requests, and
// no worker starts for it until the ban is lifted
func TestBanStopsWorkers(t *testing.T) {
	socket := socketPath(t)
	n := newUnixNode(t, func(cfg *config.Config) { cfg.AdminSocket = socket })
	stop, err := n.srv.startAdmin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	c := admin.NewClient(socket)
	n.setup("/alice/", 0755, 6001, 6001)
	n.setup("/bob/", 0755, 6002, 6002)
	if code := n.status("PUT", "/bob/f", "data", n.as("bob")...); code != 201 {
		t.Fatalf("PUT as bob: %d", code)
	}
	bob := workerOf(t, "bob")

	body, send := io.Pipe()
	req, _ := http.NewRequest("PUT", n.url("/alice/slow"), body)
	req.SetBasicAuth(basicUser, basicPass)
	req.ContentLength = 10
	done := make(chan int, 1)
	go func() {
		resp, err := n.ts.Client().Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	send.Write([]byte("12345"))
	eventually(t, "alice's worker", func() bool { return len(workers(t)["alice"]) == 1 })

	killed := metrics.WorkerExits.Get("killed")
	var res admin.BanResult
	if err := c.Do("PUT", "/v1/bans/alice", nil, &res); err != nil || !res.Added || res.WorkersKilled != 1 {
		t.Fatalf("ban: %+v, %v", res, err)
	}
	if len(workers(t)["alice"]) != 0 || metrics.WorkerExits.Get("killed") != killed+1 {
		t.Errorf("alice's workers once banned: %v", workers(t)["alice"])
	}
	send.CloseWithError(errors.New("banned"))
	if code := <-done; code == 201 {
		t.Error("alice's upload completed")
	}
	if _, ok := n.read("/alice/slow"); ok {
		t.Error("alice's aborted upload was stored")
	}
	if code := n.status("GET", "/bob/f", "", n.as("bob")...); code != 200 || workerOf(t, "bob") != bob {
		t.Errorf("bob's GET: %d, bob's worker %d (was %d)", code, workerOf(t, "bob"), bob)
	}

	// Requests that were authenticated before the ban get no worker
	rec := httptest.NewRecorder()
	n.srv.Workers.ServeHTTP(rec, httptest.NewRequest("GET", "/webdav/alice/", nil), n.accounts["alice"])
	if rec.Code != 403 || len(workers(t)["alice"]) != 0 {
		t.Errorf("a request of alice past authentication: %d, workers %v", rec.Code, workers(t)["alice"])
	}

	if err := c.Do("DELETE", "/v1/bans/alice", nil, nil); err != nil {
		t.Fatal(err)
	}
	if code := n.status("PUT", "/alice/f", "data"); code != 201 {
		t.Errorf("PUT as alice once the ban is lifted: %d", code)
	}
}

// Virtual files behave through a worker as they do without: what comes before they stop
// reaches the client, and the front process counts the worker's requests
func TestWorkerYolo(t *testing.T) {
	n := newUnixNode(t, withYolo)
	testYoloCut(t, n.node)
	n = newUnixNode(t, func(cfg *config.Config) {
		withYolo(cfg)
		cfg.YoloMaxSilence = 20 * time.Second
	})
	testYoloStall(t, n.node)
	// A client that goes ends its request in the worker
	eventually(t, "the requests to end", func() bool {
		ws := n.srv.Workers.Workers()
		return len(ws) == 1 && ws[0].Requests == 0
	})
	if status := n.status("GET", "/5gb", ""); status != 400 {
		t.Errorf("a name beyond the limits: %d", status)
	}

	// Uploads too, which the worker of their account remembers
	n = newUnixNode(t, withYolo)
	testYoloUpload(t, n.node)
	testYoloUploadDropped(t, n.node)
	testYoloTime(t, newUnixNode(t, withShortTime).node)

	// Workers have no directory: that weed runs in /, which it does not export, is no
	// matter
	t.Chdir("/")
	n = newUnixNode(t, withYolo)
	if _, body := n.do("GET", "/1kb", ""); len(body) != 1000 {
		t.Errorf("run in /: %d bytes", len(body))
	}
	if resp, _ := n.do("GET", n.ts.URL+"/healthz", ""); resp.StatusCode != 200 {
		t.Errorf("/healthz: %d", resp.StatusCode)
	}
}

// A request whose client goes before it is answered counts as 499, not as an error of
// weed's; one whose worker dies, as 502
func TestClientGone(t *testing.T) {
	requests := func(method, code string) int64 { return metrics.HTTPRequests.Get(method, code) }
	// begin makes a request that lasts, and returns two ways for its client to go:
	// closing the connection, and breaking it
	begin := func(t *testing.T, n *unixNode, method, path string, body io.Reader) (leave, reset func()) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		conns := make(chan net.Conn, 1)
		tr := n.ts.Client().Transport.(*http.Transport).Clone()
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := new(net.Dialer).DialContext(ctx, network, addr)
			conns <- conn
			return conn, err
		}
		t.Cleanup(tr.CloseIdleConnections)
		req, _ := http.NewRequestWithContext(ctx, method, n.url(path), body)
		req.SetBasicAuth(basicUser, basicPass)
		req.Header.Set("Depth", "0")
		if body != nil {
			req.ContentLength = 1 << 20
		}
		go func() {
			if resp, err := tr.RoundTrip(req); err == nil {
				resp.Body.Close()
			}
		}()
		eventually(t, "the request to reach the worker", func() bool {
			ws := n.srv.Workers.Workers()
			return len(ws) == 1 && ws[0].Requests == 1
		})
		time.Sleep(200 * time.Millisecond) // the worker has the request, and waits
		return cancel, func() {
			conn := (<-conns).(*net.TCPConn)
			conn.SetLinger(0)
			conn.Close()
		}
	}
	slow := func(cfg *config.Config) {
		withYolo(cfg)
		cfg.YoloMaxSilence = time.Minute
	}
	upload := func(t *testing.T) io.Reader { // which comes slowly
		body, send := io.Pipe()
		go func() {
			for {
				if _, err := send.Write(make([]byte, 1<<10)); err != nil {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()
		t.Cleanup(func() { body.Close() })
		return body
	}
	for _, tc := range []struct {
		name, method, path string
		body               func(*testing.T) io.Reader
		mod                func(*config.Config)
	}{
		{"a file's data that does not come yet", "GET", "/1kb-latency30s", nil, slow},
		{"a listing", "PROPFIND", "/1kb-latency30s", nil, slow},
		{"an upload thrown away", "PUT", "/null/ok/f", upload, slow},
		{"an upload", "PUT", "/alice/f", upload, nil},
	} {
		n := newUnixNode(t, tc.mod)
		if tc.mod == nil {
			n.setup("/alice/", 0755, 6001, 6001)
		}
		for _, end := range []string{"the client leaves", "the connection breaks", "the worker dies"} {
			t.Run(tc.name+", "+end, func(t *testing.T) {
				if n.status("OPTIONS", "/", "") != 200 { // a worker, ready
					t.Error("OPTIONS")
				}
				var body io.Reader
				if tc.body != nil {
					body = tc.body(t)
				}
				gone, failed := requests(tc.method, "499"), requests(tc.method, "502")
				leave, reset := begin(t, n, tc.method, tc.path, body)
				got, want := [2]int64{}, [2]int64{1, 0}
				switch end {
				case "the client leaves":
					leave()
				case "the connection breaks":
					reset()
				default:
					if _, err := n.srv.Workers.Kill("alice"); err != nil {
						t.Fatal(err)
					}
					want = [2]int64{0, 1}
				}
				for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
					got = [2]int64{requests(tc.method, "499") - gone, requests(tc.method, "502") - failed}
					if got == want {
						break
					}
				}
				if got != want {
					t.Errorf("499 and 502: %v, want %v", got, want)
				}
			})
		}
	}
}

// A write that the storage refuses for lack of space gets 507, not 500 nor 403, and
// is counted: an upload, the files that a COPY writes, a collection
func TestUnixNoSpace(t *testing.T) {
	n := newUnixNode(t, nil)
	n.setup("/alice/", 0755, 6001, 6001)
	full := n.local("/alice/full")
	n.setup("/alice/full/", 0755, 6001, 6001)
	if out, err := exec.Command("mount", "-t", "tmpfs", "-o", "size=64k,nr_inodes=32,mode=0755,uid=6001,gid=6001", "full", full).CombinedOutput(); err != nil {
		t.Skipf("cannot mount a tmpfs: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command("umount", "-l", full).Run() })
	big := strings.Repeat("x", 256<<10)
	n.write("/alice/big", big) // outside, to COPY in
	os.Chown(n.local("/alice/big"), 6001, 6001)
	before := metrics.StorageFull.Get("full")

	if resp, msg := n.do("PUT", "/alice/full/f", big, n.as("alice")...); resp.StatusCode != 507 {
		t.Errorf("PUT larger than the storage: %d %q, want 507", resp.StatusCode, msg)
	}
	if resp, msg := n.do("COPY", "/alice/big", "", append(n.as("alice"), "Destination", "/webdav/alice/full/copy")...); resp.StatusCode != 507 {
		t.Errorf("COPY larger than the storage: %d %q, want 507", resp.StatusCode, msg)
	}
	// Without inodes left, the storage refuses a new directory too
	for i := 0; os.WriteFile(fmt.Sprintf("%s/i%d", full, i), nil, 0o644) == nil && i < 100; i++ {
	}
	if resp, msg := n.do("MKCOL", "/alice/full/dir", "", n.as("alice")...); resp.StatusCode != 507 {
		t.Errorf("MKCOL on a full storage: %d %q, want 507", resp.StatusCode, msg)
	}
	eventually(t, "the refusals to be counted", func() bool { return metrics.StorageFull.Get("full")-before >= 3 })
	if left, _ := filepath.Glob(full + "/.weed-*"); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}
