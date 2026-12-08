package server

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/labkode/weed/internal/config"
	"github.com/labkode/weed/internal/metrics"
)

func scrape(t *testing.T, n *node) string {
	w := httptest.NewRecorder()
	n.srv.MetricsHandler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != 200 {
		t.Fatalf("/metrics: %d", w.Code)
	}
	return w.Body.String()
}

func TestMetrics(t *testing.T) {
	n := newNode(t, nil)
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "4")
		w.Write([]byte("data"))
	}))
	defer src.Close()

	before := map[string]int64{
		"put":       metrics.HTTPRequests.Get("PUT", "201"),
		"brew":      metrics.HTTPRequests.Get("other", "401"),
		"mismatch":  metrics.ChecksumMismatches.Get("put"),
		"tpcOK":     metrics.TPCTransfers.Get("pull", "success"),
		"tpcFail":   metrics.TPCTransfers.Get("pull", "failure"),
		"tpcBad":    metrics.ChecksumMismatches.Get("tpc_pull"),
		"tpcBytes":  metrics.TPCBytes.Get("pull"),
		"upload":    metrics.UploadBytes.Get(),
		"basic":     metrics.Auth.Get("basic", "success"),
		"unauth":    metrics.Auth.Get("none", "unauthorized"),
		"forbidden": metrics.Auth.Get("macaroon", "forbidden"),
		"reloads":   metrics.Reloads.Get("success"),
		"tpcActive": metrics.TPCActive.Get("pull"),
		"respBytes": metrics.HTTPResponseBytes.Get("GET"),
	}

	n.do("PUT", "/a", "12345")
	n.do("PUT", "/b", "x", "Repr-Digest", "adler=:AAAAAA==:")
	n.do("GET", "/a", "")
	n.do("BREW", "/a", "", "Authorization", "none")
	ro, _ := n.mint("/", `{"caveats":["activity:DOWNLOAD"]}`)
	n.do("DELETE", "/a", "", "Authorization", "Bearer "+ro)
	copyTPC(t, n, "/c", "Source", src.URL+"/f")
	copyTPC(t, n, "/d", "Source", src.URL+"/f", "Repr-Digest", "adler=:AAAAAA==:")
	n.srv.Reload()

	for name, c := range map[string]struct {
		got  int64
		want int64
	}{
		"put":       {metrics.HTTPRequests.Get("PUT", "201"), 1},
		"brew":      {metrics.HTTPRequests.Get("other", "401"), 1},
		"mismatch":  {metrics.ChecksumMismatches.Get("put"), 1},
		"tpcOK":     {metrics.TPCTransfers.Get("pull", "success"), 1},
		"tpcFail":   {metrics.TPCTransfers.Get("pull", "failure"), 1},
		"tpcBad":    {metrics.ChecksumMismatches.Get("tpc_pull"), 1},
		"tpcBytes":  {metrics.TPCBytes.Get("pull"), 8},
		"upload":    {metrics.UploadBytes.Get(), 5},
		"unauth":    {metrics.Auth.Get("none", "unauthorized"), 1},
		"forbidden": {metrics.Auth.Get("macaroon", "forbidden"), 1},
		"reloads":   {metrics.Reloads.Get("success"), 1},
		"tpcActive": {metrics.TPCActive.Get("pull"), 0},
		"respBytes": {metrics.HTTPResponseBytes.Get("GET"), 5},
	} {
		if d := c.got - before[name]; d != c.want {
			t.Errorf("%s: changed by %d, want %d", name, d, c.want)
		}
	}
	if d := metrics.Auth.Get("basic", "success") - before["basic"]; d < 4 {
		t.Errorf("basic successes: %d", d)
	}

	body := scrape(t, n)
	for _, re := range []string{
		`(?m)^weed_http_requests_total\{method="PUT",code="201"\} \d+$`,
		`(?m)^weed_tpc_transfers_total\{mode="pull",result="success"\} \d+$`,
		`(?m)^weed_build_info\{version="[^"]*",revision="[0-9a-f]*",modified="(true|false)",goversion="go[^"]*",build="(go|sha256):[^"]+"\} 1$`,
	} {
		if !regexp.MustCompile(re).MatchString(body) {
			t.Errorf("no match for %s in:\n%s", re, body)
		}
	}
	if strings.Contains(body, "weed_crl_expiry") || strings.Contains(body, "weed_tls_certificate_expiry") {
		t.Error("expiry gauges without CRLs or a TLS certificate")
	}
}

// With server.metrics_by_account, the metrics name the accounts that logged in, and no
// one else
func TestMetricsByAccount(t *testing.T) {
	t.Cleanup(func() { metrics.ByAccount(false) })
	n := newNode(t, func(cfg *config.Config, _ string) { cfg.MetricsByAccount = true })
	requests := func(account, code string) int64 { return metrics.HTTPRequests.GetFor(account, "PUT", code) }
	n.do("PUT", "/a", "12345")
	n.do("PUT", "/a", "x", "Authorization", "none")
	n.do("PUT", "/a", "x", "Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("mallory:guess")))
	ro, _ := n.mint("/", `{"caveats":["activity:DOWNLOAD"]}`)
	n.do("PUT", "/a", "x", "Authorization", "Bearer "+ro)
	n.do("GET", "/a", "")
	if a, b, c := requests(basicUser, "201"), requests("", "401"), requests(basicUser, "403"); a != 1 || b != 2 || c != 1 {
		t.Errorf("%d uploads, %d without credentials, %d forbidden", a, b, c)
	}
	if got := metrics.HTTPResponseBytes.GetFor(basicUser, "GET"); got != 5 {
		t.Errorf("downloaded %d bytes", got)
	}
	if a, b, c := metrics.Auth.GetFor(basicUser, "basic", "success"), metrics.Auth.GetFor(basicUser, "macaroon", "forbidden"), metrics.Auth.GetFor("", "none", "unauthorized"); a != 3 || b != 1 || c != 2 {
		t.Errorf("logins: %d, forbidden: %d, unauthorized: %d", a, b, c)
	}
	body := scrape(t, n)
	for _, want := range []string{
		`weed_http_requests_total{method="PUT",code="201",account="` + basicUser + `"} 1`,
		`weed_http_requests_total{method="PUT",code="401",account="none"} 2`,
		`weed_requests_in_progress{kind="upload",account="` + basicUser + `"} 0`,
		`weed_auth_requests_total{method="basic",result="success",account="` + basicUser + `"} 3`,
	} {
		if !strings.Contains(body, "\n"+want+"\n") {
			t.Errorf("no %s in:\n%s", want, grepLines(body, "account="))
		}
	}
	if strings.Contains(body, "mallory") {
		t.Errorf("named an account that did not log in:\n%s", grepLines(body, "mallory"))
	}
}

func TestExpiryGauges(t *testing.T) {
	// TestReloadCRLRevokesCertificate's setup, plus a TLS certificate loaded by the server
	n := newNode(t, func(cfg *config.Config, _ string) {})
	n.srv.Config.TLSCert, n.srv.Config.TLSKey = writeTestKeyPair(t)
	if err := n.srv.loadCertificate(); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^weed_tls_certificate_expiry_timestamp_seconds \d\.\d+e\+09$`).MatchString(scrape(t, n)) {
		t.Errorf("no TLS certificate expiry in:\n%s", scrape(t, n))
	}
}

func TestHealthz(t *testing.T) {
	n := newNode(t, nil)
	resp, body := n.do("GET", n.ts.URL+"/healthz", "", "Authorization", "none")
	if resp.StatusCode != 200 || body != "ok\n" {
		t.Fatalf("/healthz: %d %q", resp.StatusCode, body)
	}
	os.RemoveAll(n.dir)
	if resp, _ := n.do("GET", n.ts.URL+"/healthz", "", "Authorization", "none"); resp.StatusCode != 503 {
		t.Fatalf("/healthz without storage: %d", resp.StatusCode)
	}
}

// While storage hangs, /healthz makes no other stat than the one in progress, so that
// polling it does not block a thread at every call
func TestStorageProbe(t *testing.T) {
	var sp storageProbe
	var stats atomic.Int32
	hung := make(chan struct{})
	stat := func() error {
		stats.Add(1)
		<-hung
		return nil
	}
	first := sp.check(stat)
	for range 10 {
		if p := sp.check(stat); p != first {
			t.Fatal("a second stat while one is in progress")
		}
	}
	close(hung)
	<-first.done
	if first.err != nil || stats.Load() != 1 {
		t.Fatalf("first stat: %v, %d stats", first.err, stats.Load())
	}
	// Once it has returned, the next call makes a new one
	gone := errors.New("gone")
	p := sp.check(func() error { stats.Add(1); return gone })
	<-p.done
	if p == first || p.err != gone || stats.Load() != 2 {
		t.Errorf("stat after the first returned: %v, %d stats", p.err, stats.Load())
	}
}
