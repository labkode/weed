// Package metrics exposes counters and gauges in the Prometheus text format.
package metrics

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// A Vec is a family of counters or gauges told apart by label values
type Vec struct {
	name, help, kind string
	labels           []string
	seconds          bool // values are nanoseconds, written as seconds (see InSeconds)

	mu     sync.RWMutex
	values map[series]*atomic.Int64
}

// A series is one of the values of a Vec
type series struct {
	labels  string // joined label values
	account string // the value of the label account, which it does not have if "" (see ByAccount)
}

var (
	registryMu sync.Mutex
	registry   []*Vec
)

func newVec(kind, name, help string, labels ...string) *Vec {
	v := &Vec{name: name, help: help, kind: kind, labels: labels, values: make(map[series]*atomic.Int64)}
	registryMu.Lock()
	registry = append(registry, v)
	registryMu.Unlock()
	return v
}

// NewCounter registers a counter family
func NewCounter(name, help string, labels ...string) *Vec {
	return newVec("counter", name, help, labels...)
}

// NewGauge registers a gauge family
func NewGauge(name, help string, labels ...string) *Vec {
	return newVec("gauge", name, help, labels...)
}

// InSeconds makes the values of v durations: added as nanoseconds (time.Duration),
// written as seconds
func (v *Vec) InSeconds() *Vec {
	v.seconds = true
	return v
}

// key joins label values, the labels of a series
func (v *Vec) key(labelValues []string) string {
	if len(labelValues) != len(v.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d labels, got %d", v.name, len(v.labels), len(labelValues)))
	}
	return strings.Join(labelValues, "\x00")
}

func (v *Vec) value(key series) *atomic.Int64 {
	v.mu.RLock()
	val, ok := v.values[key]
	v.mu.RUnlock()
	if ok {
		return val
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if val, ok = v.values[key]; !ok {
		val = new(atomic.Int64)
		v.values[key] = val
	}
	return val
}

// Add adds n to the value with the given label values
func (v *Vec) Add(n int64, labelValues ...string) {
	if forwarding.Load() {
		forwardChange(v, labelValues, n)
		return
	}
	v.value(series{labels: v.key(labelValues)}).Add(n)
}

// AddFor is Add, for a request of an account ("" if its credentials map to none). The
// front process calls it: workers, each of which serves one account, call Add (see
// Remote).
func (v *Vec) AddFor(account string, n int64, labelValues ...string) {
	v.value(series{v.key(labelValues), accountLabel(account)}).Add(n)
}

// IncFor is AddFor of one
func (v *Vec) IncFor(account string, labelValues ...string) { v.AddFor(account, 1, labelValues...) }

// Inc adds one to the value with the given label values
func (v *Vec) Inc(labelValues ...string) { v.Add(1, labelValues...) }

// Dec subtracts one from the value with the given label values (gauges)
func (v *Vec) Dec(labelValues ...string) { v.Add(-1, labelValues...) }

// Get returns the value with the given label values
func (v *Vec) Get(labelValues ...string) int64 {
	return v.value(series{labels: v.key(labelValues)}).Load()
}

// GetFor returns the value with the given label values, of an account
func (v *Vec) GetFor(account string, labelValues ...string) int64 {
	return v.value(series{v.key(labelValues), accountLabel(account)}).Load()
}

func (v *Vec) write(w io.Writer) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", v.name, v.help, v.name, v.kind)
	v.mu.RLock()
	keys := make([]series, 0, len(v.values))
	for k := range v.values {
		keys = append(keys, k)
	}
	v.mu.RUnlock()
	slices.SortFunc(keys, func(a, b series) int {
		return cmp.Or(cmp.Compare(a.labels, b.labels), cmp.Compare(a.account, b.account))
	})
	for _, k := range keys {
		v.mu.RLock()
		val := v.values[k].Load()
		v.mu.RUnlock()
		var names, values []string
		if len(v.labels) > 0 {
			names, values = slices.Clone(v.labels), strings.Split(k.labels, "\x00")
		}
		if k.account != "" {
			names, values = append(names, "account"), append(values, k.account)
		}
		if v.seconds {
			fmt.Fprintf(w, "%s%s %g\n", v.name, Labels(names, values), float64(val)/1e9)
		} else {
			fmt.Fprintf(w, "%s%s %d\n", v.name, Labels(names, values), val)
		}
	}
}

// Labels formats a label set ({a="x",b="y"}), escaping the values
func Labels(names, values []string) string {
	if len(names) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		v := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(values[i])
		fmt.Fprintf(&b, `%s="%s"`, n, v)
	}
	b.WriteByte('}')
	return b.String()
}

// Handler serves all registered metrics, followed by what extra writes (metrics
// computed when scraped)
func Handler(extra func(w io.Writer)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		registryMu.Lock()
		vecs := append([]*Vec(nil), registry...)
		registryMu.Unlock()
		for _, v := range vecs {
			v.write(w)
		}
		if extra != nil {
			extra(w)
		}
	})
}

// WriteGauge writes a single gauge sample with its metadata
func WriteGauge(w io.Writer, name, help string, value float64, labelNames, labelValues []string) {
	WriteGaugeSamples(w, name, help, labelNames, [][]string{labelValues}, []float64{value})
}

// WriteGaugeSamples writes the samples of a gauge, one per set of label values, with
// its metadata
func WriteGaugeSamples(w io.Writer, name, help string, labelNames []string, labelValues [][]string, values []float64) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	for i, v := range values {
		fmt.Fprintf(w, "%s%s %g\n", name, Labels(labelNames, labelValues[i]), v)
	}
}

// With ByAccount, the metrics of requests have a label more, account: the account that
// the request logged in as, AccountNone if it did not, or AccountOther after the first
// maxAccounts accounts, as each has series of its own
const (
	AccountNone  = "none"
	AccountOther = "other"
	maxAccounts  = 100
)

var (
	byAccount  atomic.Bool
	accountsMu sync.RWMutex
	accounts   = map[string]bool{} // those that logged in, up to maxAccounts
)

// ByAccount says whether to count requests by account (server.metrics_by_account).
// Call it before any is counted.
func ByAccount(on bool) {
	accountsMu.Lock()
	clear(accounts)
	accountsMu.Unlock()
	byAccount.Store(on)
}

// LoggedIn notes that a request logged in as an account. The metrics name no other
// accounts: valid credentials may map to ones that do not exist.
func LoggedIn(account string) {
	if !byAccount.Load() {
		return
	}
	accountsMu.RLock()
	known := accounts[account] || len(accounts) >= maxAccounts
	accountsMu.RUnlock()
	if known {
		return
	}
	accountsMu.Lock()
	defer accountsMu.Unlock()
	if len(accounts) < maxAccounts {
		accounts[account] = true
	}
}

// accountLabel is the value of the label account for an account. It never changes once
// the account has logged in.
func accountLabel(account string) string {
	if !byAccount.Load() {
		return ""
	}
	accountsMu.RLock()
	defer accountsMu.RUnlock()
	switch {
	case accounts[account]:
		return account
	case account == "" || len(accounts) < maxAccounts:
		return AccountNone
	}
	return AccountOther
}

// The metrics weed records
var (
	HTTPRequests = NewCounter("weed_http_requests_total",
		"HTTP requests by method and status code.", "method", "code")
	HTTPResponseBytes = NewCounter("weed_http_response_bytes_total",
		"Bytes sent in HTTP response bodies, by method.", "method")
	Auth = NewCounter("weed_auth_requests_total",
		"Authentication outcomes of WebDAV requests, by the method that decided them (none when no credentials were accepted).", "method", "result")
	UploadBytes = NewCounter("weed_upload_bytes_total",
		"Bytes stored by successful uploads (PUT).")
	StorageFull = NewCounter("weed_storage_full_total",
		"Writes that the storage refused (507), by reason: full (ENOSPC), or quota, the account over its quota (EDQUOT).", "reason")
	ChecksumMismatches = NewCounter("weed_checksum_mismatches_total",
		"Transfers refused because the data did not match the client's checksum, by operation.", "operation")
	TPCTransfers = NewCounter("weed_tpc_transfers_total",
		"Finished third-party copies by mode (pull, push) and result (success, failure).", "mode", "result")
	TPCBytes = NewCounter("weed_tpc_bytes_total",
		"Bytes moved by third-party copies, by mode.", "mode")
	TPCActive = NewGauge("weed_tpc_active_transfers",
		"Third-party copies in progress, by mode.", "mode")
	RequestsInProgress = NewGauge("weed_requests_in_progress",
		"Authenticated WebDAV requests being served, by kind: download (GET), upload (PUT), tpc_pull and tpc_push (third-party copies, for as long as their COPY lasts), other (PROPFIND, MKCOL, DELETE, MOVE, local COPY, ...).", "kind")
	TPCRejected = NewCounter("weed_tpc_rejected_total",
		"Third-party copies refused because tpc.max_transfers were already running.")
	YoloRequests = NewCounter("weed_yolo_requests_total",
		"Requests for virtual files, and uploads that are thrown away (yolo.enabled), by result: served; failed, as the name asks; dropped before the end of the data, as the name asks or after yolo.max_time; refused (a name or a request that weed does not serve); busy (yolo.max_requests in progress).", "result")
	Reloads = NewCounter("weed_reloads_total",
		"Credential reloads by result (success, or partial when some file could not be read).", "result")
	Workers = NewGauge("weed_workers",
		"Worker processes, including those finishing requests after being replaced.")
	WorkerStarts = NewCounter("weed_worker_starts_total",
		"Worker processes started, by result (success, failure).", "result")
	WorkerExits = NewCounter("weed_worker_exits_total",
		"Worker processes that exited, by reason (stopped when asked to, e.g. when idle; killed, when its account was banned; failed otherwise).", "reason")
)

// Worker processes forward the changes to their metrics to the front process, which
// keeps the totals: see ForwardTo and Remote

// remoteMetrics are those that workers record
var remoteMetrics = map[*Vec]bool{
	UploadBytes: true, ChecksumMismatches: true, StorageFull: true,
	TPCTransfers: true, TPCBytes: true, TPCActive: true,
	YoloRequests: true,
}

// maxRemoteSeries bounds the label sets that the workers of an account can add to a
// metric (those of all accounts, unless they are told apart: see ByAccount)
const maxRemoteSeries = 64

type change struct {
	Name   string   `json:"m"`
	Labels []string `json:"l"`
	Delta  int64    `json:"d"`
}

var (
	forwarding atomic.Bool
	forwardMu  sync.Mutex
	forwardW   io.Writer
)

// ForwardTo sends every later change to a metric to w, a JSON line each, instead of
// recording it in this process
func ForwardTo(w io.Writer) {
	forwardMu.Lock()
	forwardW = w
	forwardMu.Unlock()
	forwarding.Store(true)
}

func forwardChange(v *Vec, labelValues []string, n int64) {
	if len(labelValues) != len(v.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d labels, got %d", v.name, len(v.labels), len(labelValues)))
	}
	line, _ := json.Marshal(change{Name: v.name, Labels: labelValues, Delta: n})
	forwardMu.Lock()
	forwardW.Write(append(line, '\n'))
	forwardMu.Unlock()
}

// Remote applies the changes forwarded by one worker. Workers are less trusted than
// the front process: only the metrics they record are accepted, as those of the
// worker's account, with a bounded number of label sets.
type Remote struct {
	Account string // whose requests the worker serves

	mu     sync.Mutex
	gauges map[*Vec]map[series]int64 // net changes to gauges, undone by Close
}

// Apply records one forwarded change
func (r *Remote) Apply(line []byte) error {
	var c change
	if err := json.Unmarshal(line, &c); err != nil {
		return fmt.Errorf("invalid metric change: %w", err)
	}
	registryMu.Lock()
	var v *Vec
	for _, candidate := range registry {
		if candidate.name == c.Name && remoteMetrics[candidate] {
			v = candidate
		}
	}
	registryMu.Unlock()
	if v == nil || len(c.Labels) != len(v.labels) {
		return fmt.Errorf("unexpected metric change %s%v", c.Name, c.Labels)
	}
	key := series{v.key(c.Labels), accountLabel(r.Account)}
	v.mu.RLock()
	_, known := v.values[key]
	n := 0
	if !known {
		for k := range v.values {
			if k.account == key.account {
				n++
			}
		}
	}
	v.mu.RUnlock()
	if n >= maxRemoteSeries {
		return errors.New("too many label sets for " + c.Name)
	}
	v.value(key).Add(c.Delta)
	if v.kind == "gauge" {
		r.mu.Lock()
		if r.gauges == nil {
			r.gauges = make(map[*Vec]map[series]int64)
		}
		if r.gauges[v] == nil {
			r.gauges[v] = make(map[series]int64)
		}
		r.gauges[v][key] += c.Delta
		r.mu.Unlock()
	}
	return nil
}

// Close undoes the worker's changes to gauges, which describe what it was doing
func (r *Remote) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for v, changes := range r.gauges {
		for key, d := range changes {
			v.value(key).Add(-d)
		}
	}
	r.gauges = nil
}

// davMethods are the methods counted by name; others are counted as "other" so
// that clients cannot create unbounded label values
var davMethods = map[string]bool{
	"GET": true, "HEAD": true, "PUT": true, "POST": true, "DELETE": true, "OPTIONS": true,
	"PROPFIND": true, "PROPPATCH": true, "MKCOL": true, "COPY": true, "MOVE": true, "LOCK": true, "UNLOCK": true,
}

// Method returns the label value for an HTTP method
func Method(m string) string {
	if davMethods[m] {
		return m
	}
	return "other"
}
