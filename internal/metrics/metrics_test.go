package metrics

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExposition(t *testing.T) {
	c := NewCounter("test_requests_total", "Test requests.", "method", "path")
	c.Inc("GET", `a"b\c`+"\n")
	c.Add(2, "PUT", "/x")
	g := NewGauge("test_active", "Test gauge.")
	g.Inc()
	g.Inc()
	g.Dec()
	d := NewCounter("test_wait_seconds_total", "Test durations.").InSeconds()
	d.Add(int64(1500 * time.Millisecond))

	w := httptest.NewRecorder()
	Handler(func(w io.Writer) {
		WriteGauge(w, "test_computed", "Computed.", 1.5e9, []string{"k"}, []string{"v"})
	}).ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{
		"# HELP test_requests_total Test requests.\n# TYPE test_requests_total counter\n",
		`test_requests_total{method="GET",path="a\"b\\c\n"} 1` + "\n",
		`test_requests_total{method="PUT",path="/x"} 2` + "\n",
		"# TYPE test_active gauge\ntest_active 1\n",
		"# TYPE test_wait_seconds_total counter\ntest_wait_seconds_total 1.5\n",
		"# TYPE test_computed gauge\ntest_computed{k=\"v\"} 1.5e+09\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Errorf("Content-Type %q", ct)
	}
}

func TestMethodLabelsAreBounded(t *testing.T) {
	if Method("PROPFIND") != "PROPFIND" || Method("BREW") != "other" || Method("get") != "other" {
		t.Fatal("unexpected method labels")
	}
}

func TestRemote(t *testing.T) {
	line := func(name string, delta int64, labels ...string) []byte {
		b, _ := json.Marshal(change{Name: name, Labels: labels, Delta: delta})
		return append(b, '\n')
	}
	var r Remote
	before := UploadBytes.Get()
	if err := r.Apply(line("weed_upload_bytes_total", 100)); err != nil {
		t.Fatal(err)
	}
	if got := UploadBytes.Get() - before; got != 100 {
		t.Errorf("upload bytes grew by %d", got)
	}
	activeBefore := TPCActive.Get("pull")
	r.Apply(line("weed_tpc_active_transfers", 1, "pull"))
	r.Apply(line("weed_tpc_active_transfers", 1, "pull"))
	r.Apply(line("weed_tpc_active_transfers", -1, "pull"))
	if got := TPCActive.Get("pull") - activeBefore; got != 1 {
		t.Errorf("active transfers grew by %d", got)
	}

	// Workers only report what they record
	for _, bad := range [][]byte{
		line("weed_http_requests_total", 1, "GET", "200"), // recorded by the front process
		line("weed_reloads_total", 1, "success"),
		line("weed_no_such_metric", 1),
		line("weed_tpc_bytes_total", 1), // missing label
		[]byte("not json"),
	} {
		if err := r.Apply(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	// ...with a bounded number of label sets
	var err error
	for i := 0; i < maxRemoteSeries+1 && err == nil; i++ {
		err = r.Apply(line("weed_checksum_mismatches_total", 1, fmt.Sprint("op", i)))
	}
	if err == nil {
		t.Error("unbounded label sets")
	}

	// Gauges describe what the worker was doing, which ends with it
	r.Close()
	if got := TPCActive.Get("pull"); got != activeBefore {
		t.Errorf("active transfers %d after the worker exited, want %d", got, activeBefore)
	}
	if got := UploadBytes.Get() - before; got != 100 {
		t.Errorf("counters changed when the worker exited: %d", got)
	}
}

func TestForwardTo(t *testing.T) {
	var buf bytes.Buffer
	ForwardTo(&buf)
	defer func() { forwarding.Store(false) }()
	before := UploadBytes.Get()
	UploadBytes.Add(5)
	TPCActive.Inc("push")
	if UploadBytes.Get() != before {
		t.Error("forwarded changes are also recorded locally")
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("forwarded %q", buf.String())
	}
	var r Remote
	for _, l := range lines {
		if err := r.Apply([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	if UploadBytes.Get() != before+5 {
		t.Error("forwarded change not applied")
	}
	r.Close()
}

// expose is what the metrics of a Vec look like
func expose(v *Vec) string {
	var b strings.Builder
	v.write(&b)
	_, samples, _ := strings.Cut(b.String(), "# TYPE")
	_, samples, _ = strings.Cut(samples, "\n")
	return samples
}

func TestByAccount(t *testing.T) {
	defer ByAccount(false)
	c := NewCounter("test_by_account_total", "Test requests.", "code")
	plain := NewCounter("test_by_account_plain_total", "Test requests.")

	// By default, the metrics do not tell accounts apart
	LoggedIn("ship")
	c.IncFor("ship", "200")
	c.IncFor("", "401")
	plain.AddFor("ship", 5)
	if got, want := expose(c)+expose(plain), `test_by_account_total{code="200"} 1
test_by_account_total{code="401"} 1
test_by_account_plain_total 5
`; got != want {
		t.Errorf("not by account:\n%swant:\n%s", got, want)
	}

	// They do, once accounts log in
	ByAccount(true)
	LoggedIn("ship")
	LoggedIn("fcc")
	c.IncFor("ship", "200")
	c.IncFor("ship", "200")
	c.IncFor("fcc", "200")
	c.IncFor("", "401")
	c.IncFor("mallory", "403") // whose credentials are valid, but who has no account
	plain.AddFor("fcc", 7)
	if got, want := expose(c)+expose(plain), `test_by_account_total{code="200"} 1
test_by_account_total{code="200",account="fcc"} 1
test_by_account_total{code="200",account="ship"} 2
test_by_account_total{code="401"} 1
test_by_account_total{code="401",account="none"} 1
test_by_account_total{code="403",account="none"} 1
test_by_account_plain_total 5
test_by_account_plain_total{account="fcc"} 7
`; got != want {
		t.Errorf("by account:\n%swant:\n%s", got, want)
	}
	if got := c.GetFor("ship", "200"); got != 2 {
		t.Errorf("ship's requests: %d", got)
	}

	// The accounts are bounded, and keep the names they have
	for i := range 2 * maxAccounts {
		account := fmt.Sprint("user", i)
		LoggedIn(account)
		c.IncFor(account, "201")
	}
	c.IncFor("ship", "201")
	c.IncFor("", "201")
	if got := strings.Count(expose(c), `code="201"`); got != maxAccounts-2+3 { // with ship, none and other
		t.Errorf("%d series of %d accounts", got, 2*maxAccounts)
	}
	if got := c.GetFor("user199", "201"); got != maxAccounts+2 || c.GetFor("user0", "201") != 1 || c.GetFor("ship", "201") != 1 {
		t.Errorf("%d requests of other accounts in:\n%s", got, expose(c))
	}
}

// What a worker reports is its account's, whatever it says
func TestRemoteByAccount(t *testing.T) {
	ByAccount(true)
	defer ByAccount(false)
	line := func(name string, delta int64, labels ...string) []byte {
		b, _ := json.Marshal(change{Name: name, Labels: labels, Delta: delta})
		return append(b, '\n')
	}
	LoggedIn("ship")
	LoggedIn("fcc")
	ship, fcc := Remote{Account: "ship"}, Remote{Account: "fcc"}
	for _, l := range [][]byte{line("weed_tpc_bytes_total", 100, "pull"), line("weed_tpc_active_transfers", 1, "pull")} {
		if err := ship.Apply(l); err != nil {
			t.Fatal(err)
		}
	}
	if err := fcc.Apply(line("weed_tpc_active_transfers", 1, "pull")); err != nil {
		t.Fatal(err)
	}
	if err := fcc.Apply(line("weed_tpc_bytes_total", 1, "pull", "ship")); err == nil {
		t.Error("a worker said whose its changes are")
	}
	if b, s, f := TPCBytes.GetFor("ship", "pull"), TPCActive.GetFor("ship", "pull"), TPCActive.GetFor("fcc", "pull"); b != 100 || s != 1 || f != 1 {
		t.Errorf("ship's bytes %d, copies %d; fcc's copies %d", b, s, f)
	}
	if b := TPCBytes.GetFor("fcc", "pull"); b != 0 {
		t.Errorf("fcc's bytes: %d", b)
	}

	// The worker of an account cannot use up the label sets of the others
	var err error
	n := 0
	for ; n < 2*maxRemoteSeries && err == nil; n++ {
		err = ship.Apply(line("weed_checksum_mismatches_total", 1, fmt.Sprint("ship", n)))
	}
	if err == nil || n != maxRemoteSeries+1 {
		t.Errorf("refused the label set %d: %v", n, err)
	}
	if err := fcc.Apply(line("weed_checksum_mismatches_total", 1, "put")); err != nil {
		t.Error(err)
	}

	// Its gauges end with it, and not those of the others
	ship.Close()
	if s, f := TPCActive.GetFor("ship", "pull"), TPCActive.GetFor("fcc", "pull"); s != 0 || f != 1 {
		t.Errorf("once ship's worker exited, ship's copies %d, fcc's %d", s, f)
	}
	fcc.Close()
}
