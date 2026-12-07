package handlers

// Virtual files (yolo.enabled): see internal/yolo

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/labkode/weed/internal/auth"
	"github.com/labkode/weed/internal/config"
	"github.com/labkode/weed/internal/davreq"
	"github.com/labkode/weed/internal/digest"
	"github.com/labkode/weed/internal/metrics"
	"github.com/labkode/weed/internal/tpc"
	"github.com/labkode/weed/internal/yolo"
)

const (
	yoloMethods     = "OPTIONS, GET, HEAD, PROPFIND, COPY"
	errYoloReadOnly = "Virtual files are only read: GET them, or COPY them to another server. Uploads go to " + nullPrefix + "/ok/"
)

type yoloFiles struct {
	limits      yolo.Limits
	maxRequests int64
	tpcHosts    []string
	inProgress  atomic.Int64
	roll        func() int // a random number from 0 to 99
	uploads     yolo.Uploads
}

// newYoloFiles serves virtual files, if cfg enables them
func newYoloFiles(cfg *config.Config) *yoloFiles {
	if !cfg.Yolo {
		return nil
	}
	limits, err := cfg.YoloLimits()
	if err != nil {
		// Not with a valid configuration. No name is within no limits: weed then serves
		// nothing, rather than real files.
		slog.Error("no virtual files", "error", err)
	}
	return &yoloFiles{limits: limits, maxRequests: int64(cfg.YoloMaxRequests), tpcHosts: cfg.YoloTPCHosts,
		roll: func() int { return rand.IntN(100) }}
}

// mayCopyWith reports whether files may be copied to host, or from it: a user who could
// copy them anywhere could have weed send, or ask of, anyone data without end
func (y *yoloFiles) mayCopyWith(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return slices.ContainsFunc(y.tpcHosts, func(allowed string) bool {
		allowed = strings.ToLower(allowed)
		if domain, ok := strings.CutPrefix(allowed, "*"); ok {
			return strings.HasSuffix(host, domain) && len(host) > len(domain)
		}
		return host == allowed
	})
}

// refuseYolo answers a request that is not served
func refuseYolo(w http.ResponseWriter, r *http.Request, status int, reason string) {
	// HEAD's answer has no text, so the log has it, but for the list of words
	line, _, _ := strings.Cut(reason, "\n")
	slog.InfoContext(r.Context(), "refused a request for a virtual file", "method", r.Method, "path", r.URL.Path, "status", status, "reason", line)
	metrics.YoloRequests.Inc("refused")
	if res, ok := w.(*yoloResponse); ok {
		res.refused = true
	}
	http.Error(w, reason, status)
}

func yoloOptions(w http.ResponseWriter, methods string) {
	w.Header().Set("Allow", methods)
	w.Header().Set("DAV", "1")
	w.Header().Set("MS-Author-Via", "DAV")
}

// serveYolo answers the requests for virtual files. A name is read before anything else,
// so that whatever asks for a file that weed does not serve gets the same answer: 400,
// neither 404, which a test of lost files would take for what it expects, nor 5xx, which
// clients try again.
func (h *WebDAVHandler) serveYolo(w http.ResponseWriter, r *http.Request) {
	if inNull(r.URL.Path) {
		h.serveNull(w, r)
		return
	}
	y := h.yolo
	var file *yolo.File // nil for a directory
	if r.URL.Path != davreq.Prefix && !strings.HasSuffix(r.URL.Path, "/") {
		if info, ok := auth.GetAuthInfoFromContext(r.Context()); ok && slices.Contains(info.Directories, r.URL.Path) {
			refuseYolo(w, r, http.StatusForbidden, errOnlyDirectory)
			return
		}
		var err error
		if file, err = y.limits.Parse(path.Base(r.URL.Path)); err != nil {
			refuseYolo(w, r, http.StatusBadRequest, "Not a virtual file: "+err.Error())
			return
		}
	}

	var target davreq.Target
	switch r.Method {
	case http.MethodOptions:
		yoloOptions(w, yoloMethods)
		return
	case http.MethodGet, http.MethodHead:
	case "PROPFIND":
		if infiniteDepth(w, r) {
			return
		}
	case "COPY":
		var err error
		if target, err = davreq.ParseTarget(r); err != nil {
			refuseYolo(w, r, http.StatusBadRequest, err.Error())
			return
		}
		if file == nil || target.Kind != davreq.CopyPush {
			refuseYolo(w, r, http.StatusForbidden, errYoloReadOnly)
			return
		}
		if host := target.Remote.Hostname(); !y.mayCopyWith(host) {
			refuseYolo(w, r, http.StatusForbidden, fmt.Sprintf("Virtual files may not be copied to %s: yolo.tpc_hosts does not list it", host))
			return
		}
	default:
		w.Header().Set("Allow", yoloMethods)
		refuseYolo(w, r, http.StatusMethodNotAllowed, errYoloReadOnly)
		return
	}

	dir := file == nil
	if dir {
		file = &yolo.File{}
	}
	h.yoloServe(w, r, file, true, func(w http.ResponseWriter, r *http.Request, t *yolo.Transfer) {
		switch {
		case r.Method == "PROPFIND":
			h.yoloPropfind(w, r, dir, file.Size, file.ModTime())
		case dir:
			h.yoloHelp(w, r, "Virtual files: their names, such as 100gb-latency20s, say what they are.\n"+
				"Uploads go to "+nullPrefix+"/, which says how.", yolo.Words)
		case r.Method == "COPY":
			h.yoloPush(w, r, target, t)
		default:
			yoloDownload(w, r, t)
		}
	})
}

// yoloServe serves a request for file with do, within the limits: after its latency, or
// it fails, if it may
func (h *WebDAVHandler) yoloServe(w http.ResponseWriter, r *http.Request, file *yolo.File, mayFail bool,
	do func(http.ResponseWriter, *http.Request, *yolo.Transfer)) {
	y := h.yolo
	defer y.inProgress.Add(-1)
	if y.inProgress.Add(1) > y.maxRequests {
		slog.WarnContext(r.Context(), "too many requests in progress for the account (yolo.max_requests)", "max_requests", y.maxRequests)
		metrics.YoloRequests.Inc("busy")
		w.Header().Set("Retry-After", "10")
		http.Error(w, "Too many requests in progress for this account", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeoutCause(r.Context(), y.limits.MaxTime, yolo.ErrTime)
	defer cancel()
	r = r.WithContext(ctx)
	if err := yolo.Sleep(ctx, file.Latency); err != nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable) // to a client that has gone
		return
	}
	if status := file.Failure(y.roll()); status != 0 && mayFail {
		slog.InfoContext(ctx, "a request for a virtual file fails, as its name asks", "method", r.Method, "path", r.URL.Path, "status", status)
		metrics.YoloRequests.Inc("failed")
		if file.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(file.RetryAfter.Seconds()))))
		}
		http.Error(w, "The name of this virtual file asks for this failure", status)
		return
	}

	t := &yolo.Transfer{File: file, Limits: y.limits}
	res := &yoloResponse{ResponseWriter: w}
	do(res, r, t)
	stopped := t.Stopped()
	if errors.Is(context.Cause(ctx), yolo.ErrTime) {
		stopped = yolo.ErrTime
	}
	switch {
	case stopped != nil:
		metrics.YoloRequests.Inc("dropped")
		slog.InfoContext(ctx, "dropped a virtual file before its end", "method", r.Method, "path", r.URL.Path, "bytes", t.Bytes(), "reason", stopped)
		if res.answered {
			break // and then short of data, so that the connection is dropped
		}
		if h.Drop != nil {
			h.Drop(w)
			break
		}
		// Or the server would wait for the rest of a small upload first
		http.NewResponseController(w).SetReadDeadline(time.Now())
		panic(http.ErrAbortHandler)
	case !res.refused:
		metrics.YoloRequests.Inc("served")
	}
}

// yoloResponse notes whether the request was answered, and refused (see refuseYolo)
type yoloResponse struct {
	http.ResponseWriter
	answered, refused bool
}

func (y *yoloResponse) WriteHeader(status int) {
	y.answered = y.answered || status >= 200
	y.ResponseWriter.WriteHeader(status)
}

func (y *yoloResponse) Write(p []byte) (int, error) {
	y.answered = true
	return y.ResponseWriter.Write(p)
}

func (y *yoloResponse) Unwrap() http.ResponseWriter { return y.ResponseWriter }

// yoloHelp answers GET and HEAD of a directory, in which every file is, and none is
// listed: GET says how files are named
func (h *WebDAVHandler) yoloHelp(w http.ResponseWriter, r *http.Request, what, words string) {
	l := h.yolo.limits
	text := fmt.Sprintf("%s\n\n%s\nFiles are of %s at most, silent for %v at most, and take %v at most.\n",
		what, words, yolo.FormatSize(l.MaxSize), l.MaxSilence, l.MaxTime)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(text)))
	if r.Method == http.MethodGet {
		io.WriteString(w, text)
	}
}

// yoloPropfind answers PROPFIND of a virtual file, or of a directory
func (h *WebDAVHandler) yoloPropfind(w http.ResponseWriter, r *http.Request, dir bool, size int64, mt time.Time) {
	if depth := r.Header.Get("Depth"); depth != "0" && depth != "1" {
		h.davError(w, r, http.StatusBadRequest, errors.New("invalid depth"))
		return
	}
	pf, err := parsePropfind(r.Body)
	if err != nil {
		h.davError(w, r, http.StatusBadRequest, err)
		return
	}
	p := path.Clean(r.URL.Path)
	res := &resource{href: appendHref(nil, p), name: []byte(path.Base(p)), dir: dir}
	if dir {
		res.href = append(res.href, '/')
	}
	res.size, res.sec, res.nsec, res.ctype = size, mt.Unix(), int64(mt.Nanosecond()), contentType(p)
	answerPropfind(w, &pf, res)
}

// onEnd has end called once ctx ends, unless the function it returns is called before,
// which waits for a call in progress
func onEnd(ctx context.Context, end func()) (stop func()) {
	ended := make(chan struct{})
	cancel := context.AfterFunc(ctx, func() {
		defer close(ended)
		end()
	})
	return func() {
		if !cancel() {
			<-ended
		}
	}
}

// yoloDownload answers GET and HEAD of a virtual file
func yoloDownload(w http.ResponseWriter, r *http.Request, t *yolo.Transfer) {
	f, mt := t.File, t.File.ModTime()
	yoloDigests(w, r, f.AnnouncedAdler32)
	w.Header().Set("ETag", string(appendETag(nil, mt.Unix(), int64(mt.Nanosecond()), f.Size)))
	w.Header().Set("Content-Type", contentType(r.URL.Path))

	// The end of the request's context ends a transfer that waits for the file, and, with
	// a deadline, one that waits for its client. The server then closes the connection.
	rc := http.NewResponseController(w)
	defer onEnd(r.Context(), func() { rc.SetWriteDeadline(time.Now()) })()
	if f.Rate > 0 || f.Stall > 0 || f.Cut > 0 {
		w = flushingWriter{w, rc}
	}
	http.ServeContent(w, r, "", mt, t.Reader(r.Context()))
}

// yoloDigests answers Want-Repr-Digest and Want-Digest, with the adler32 of the file
func yoloDigests(w http.ResponseWriter, r *http.Request, adler32 func() uint32) {
	want := slices.Contains(digest.ParseWant(r.Header.Get("Want-Repr-Digest")), digest.Adler)
	legacy := slices.Contains(digest.ParseWantLegacy(r.Header.Get("Want-Digest")), digest.Adler)
	if !want && !legacy {
		return
	}
	sum := binary.BigEndian.AppendUint32(nil, adler32())
	if want {
		w.Header().Set("Repr-Digest", digest.FormatReprDigest(digest.Set{digest.Adler: sum}))
	}
	if legacy {
		w.Header().Set("Digest", digest.FormatLegacy(digest.Adler, sum))
	}
}

// flushingWriter sends at once what is written: the data before a pause is not kept back
type flushingWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
}

func (f flushingWriter) Write(p []byte) (int, error) {
	n, err := f.ResponseWriter.Write(p)
	if err == nil {
		err = f.rc.Flush()
	}
	return n, err
}

// yoloPush copies a virtual file to another server
func (h *WebDAVHandler) yoloPush(w http.ResponseWriter, r *http.Request, target davreq.Target, t *yolo.Transfer) {
	job, ok := h.newTPCJob(w, r, target)
	if !ok {
		return
	}
	job.Mode, job.Size = tpc.Push, t.File.Size
	job.Name, _ = davreq.Strip(r.URL.Path)
	job.Open = func(ctx context.Context) (io.ReadCloser, error) { return t.Reader(ctx), nil }
	h.TPC.Serve(w, r, job)
}
