package handlers

// Uploads to weed that serves virtual files (yolo.enabled): they are read and thrown
// away, see internal/yolo

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/labkode/weed/internal/auth"
	"github.com/labkode/weed/internal/davreq"
	"github.com/labkode/weed/internal/digest"
	"github.com/labkode/weed/internal/metrics"
	"github.com/labkode/weed/internal/tpc"
	"github.com/labkode/weed/internal/yolo"
)

const (
	// nullPrefix is where uploads go: to nullPrefix/<how they misbehave>/<any path>
	nullPrefix    = davreq.Prefix + "/null"
	nullMethods   = "OPTIONS, HEAD, PROPFIND, PUT, MKCOL, DELETE, MOVE, COPY"
	errNullUnread = "Uploads are thrown away: what they were is known, for some time (HEAD, PROPFIND), but they cannot be read"
	errNullCopy   = "Uploads are thrown away: they cannot be copied, only replaced by the copy of a file from another server"
	errNullFixed  = "This directory is always there"
)

// maxNullPath is the longest path of an upload, as of the files of most file systems
const maxNullPath = 4096

// nullRequest is a request for an upload, or for a directory of them
type nullRequest struct {
	path   string // of the URL, clean
	file   *yolo.File
	root   string // the directory that says how its uploads misbehave; "" for nullPrefix
	upload yolo.Upload
	exists bool
	target davreq.Target // of MOVE and COPY
	t      *yolo.Transfer
}

// etag is that of the upload, if it exists
func (n *nullRequest) etag() string {
	if !n.exists {
		return ""
	}
	mt := n.upload.ModTime
	return string(appendETag(nil, mt.Unix(), int64(mt.Nanosecond()), n.upload.Size))
}

// parseNull reads the path of an upload: the name of the directory of nullPrefix that it
// is in is read before anything else, as those of virtual files are
func (y *yoloFiles) parseNull(p string) (*nullRequest, error) {
	n := &nullRequest{path: path.Clean(p), file: &yolo.File{}}
	if len(p) > maxNullPath {
		return nil, fmt.Errorf("the path is longer than %d bytes", maxNullPath)
	}
	mode, name, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(n.path, nullPrefix), "/"), "/")
	if mode != "" {
		file, err := y.limits.ParseUploads(mode)
		if err != nil {
			return nil, fmt.Errorf("uploads go to %s/ok/, or to a directory that says how they misbehave: %w", nullPrefix, err)
		}
		n.file, n.root = file, nullPrefix+"/"+mode
	}
	if name == "" { // always there
		n.upload, n.exists = yolo.Upload{Dir: true, ModTime: (&yolo.File{}).ModTime()}, true
		return n, nil
	}
	n.upload, n.exists = y.uploads.Get(n.path)
	if strings.HasSuffix(p, "/") && !n.upload.Dir {
		n.exists = false // a file is no directory
	}
	return n, nil
}

// fixed reports whether the request is for a directory that is always there
func (n *nullRequest) fixed() bool { return n.path == nullPrefix || n.path == n.root }

// inNull reports whether the URL path p is that of an upload, or a directory of them
func inNull(p string) bool { return p == nullPrefix || strings.HasPrefix(p, nullPrefix+"/") }

// serveNull answers the requests for uploads
func (h *WebDAVHandler) serveNull(w http.ResponseWriter, r *http.Request) {
	y := h.yolo
	n, err := y.parseNull(r.URL.Path)
	if err != nil {
		refuseYolo(w, r, http.StatusBadRequest, "Not an upload: "+err.Error())
		return
	}
	switch r.Method {
	case http.MethodOptions:
		yoloOptions(w, nullMethods)
		return
	case http.MethodGet, http.MethodHead, http.MethodPut, "MKCOL", http.MethodDelete:
	case "PROPFIND":
		if infiniteDepth(w, r) {
			return
		}
	case "MOVE", "COPY":
		if n.target, err = davreq.ParseTarget(r); err != nil {
			refuseYolo(w, r, http.StatusBadRequest, err.Error())
			return
		}
		if r.Method == "MOVE" {
			break
		}
		if n.target.Kind != davreq.CopyPull {
			refuseYolo(w, r, http.StatusForbidden, errNullCopy)
			return
		}
		if host := n.target.Remote.Hostname(); !y.mayCopyWith(host) {
			refuseYolo(w, r, http.StatusForbidden, fmt.Sprintf("Files may not be copied from %s: yolo.tpc_hosts does not list it", host))
			return
		}
	default:
		w.Header().Set("Allow", nullMethods)
		refuseYolo(w, r, http.StatusMethodNotAllowed, "Uploads are only written")
		return
	}
	// The paths that a token covers as directories only. Directories are not renamed.
	if info, ok := auth.GetAuthInfoFromContext(r.Context()); ok && slices.ContainsFunc(info.Directories, func(d string) bool {
		u, exists := y.uploads.Get(d)
		return exists && !u.Dir || r.Method == "MOVE"
	}) {
		refuseYolo(w, r, http.StatusForbidden, errOnlyDirectory)
		return
	}

	// Only uploads fail, or the percentage that do would be another
	uploads := r.Method == http.MethodPut || r.Method == "COPY"
	h.yoloServe(w, r, n.file, uploads, func(w http.ResponseWriter, r *http.Request, t *yolo.Transfer) {
		n.t = t
		switch r.Method {
		case http.MethodGet, http.MethodHead, "PROPFIND":
			h.nullRead(w, r, n)
		case http.MethodPut:
			h.nullPut(w, r, n)
		case "COPY":
			h.nullPull(w, r, n)
		default:
			h.nullChange(w, r, n)
		}
	})
}

// nullRead answers what asks for what was uploaded: for all but the data
func (h *WebDAVHandler) nullRead(w http.ResponseWriter, r *http.Request, n *nullRequest) {
	u := n.upload
	switch {
	case !n.exists:
		http.NotFound(w, r)
	case r.Method == "PROPFIND":
		h.yoloPropfind(w, r, u.Dir, u.Size, u.ModTime)
	case u.Dir:
		h.yoloHelp(w, r, "Uploads are taken, to "+nullPrefix+"/ok/ and any path, and thrown away.\n"+
			"In place of ok, the names of other directories, such as rate50mb, say how uploads misbehave.", yolo.UploadWords)
	case r.Method == http.MethodGet:
		w.Header().Set("Allow", nullMethods)
		refuseYolo(w, r, http.StatusMethodNotAllowed, errNullUnread)
	default:
		yoloDigests(w, r, func() uint32 { return u.Adler32 })
		w.Header().Set("ETag", n.etag())
		w.Header().Set("Last-Modified", u.ModTime.UTC().Format(http.TimeFormat))
		w.Header().Set("Content-Type", contentType(n.path))
		w.Header().Set("Content-Length", strconv.FormatInt(u.Size, 10))
	}
}

// nullChange answers MKCOL, DELETE and MOVE
func (h *WebDAVHandler) nullChange(w http.ResponseWriter, r *http.Request, n *nullRequest) {
	uploads := &h.yolo.uploads
	switch r.Method {
	case "MKCOL":
		if r.ContentLength != 0 {
			http.Error(w, "MKCOL with a body", http.StatusUnsupportedMediaType)
			return
		}
		if n.fixed() {
			http.Error(w, errNullFixed, http.StatusMethodNotAllowed)
			return
		}
		if _, err := uploads.Add(n.root, n.path, yolo.Upload{Dir: true, ModTime: time.Now()}, false); err != nil {
			http.Error(w, "It exists", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusCreated)

	case http.MethodDelete:
		if n.fixed() {
			refuseYolo(w, r, http.StatusForbidden, errNullFixed)
			return
		}
		if !n.exists || !uploads.Remove(n.path) {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case "MOVE":
		if !inNull(n.target.Local) {
			refuseYolo(w, r, http.StatusForbidden, "Uploads are only renamed inside "+nullPrefix+"/")
			return
		}
		to, err := h.yolo.parseNull(n.target.Local)
		if err != nil {
			refuseYolo(w, r, http.StatusBadRequest, "Not an upload: "+err.Error())
			return
		}
		switch {
		case !n.exists:
			http.NotFound(w, r)
			return
		case n.upload.Dir || to.exists && to.upload.Dir:
			refuseYolo(w, r, http.StatusForbidden, "Only files are renamed, to the names of files")
			return
		case to.path == n.path:
			http.Error(w, "Destination equals source", http.StatusForbidden)
			return
		case to.exists && r.Header.Get("Overwrite") == "F":
			http.Error(w, "Destination exists and Overwrite is F", http.StatusPreconditionFailed)
			return
		}
		replace := r.Header.Get("Overwrite") != "F" && !mayNotOverwrite(r)
		replaced, err := uploads.Rename(n.path, to.root, to.path, replace)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			http.NotFound(w, r)
		case err != nil && mayNotOverwrite(r):
			http.Error(w, errNoOverwrite, http.StatusForbidden)
		case err != nil:
			http.Error(w, "Destination exists", http.StatusPreconditionFailed)
		case replaced:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusCreated)
		}
	}
}

// mayUpload answers why an upload may not be taken, before its data is
func mayUpload(w http.ResponseWriter, r *http.Request, n *nullRequest) bool {
	switch {
	case n.upload.Dir || strings.HasSuffix(r.URL.Path, "/"):
		http.Error(w, "A collection is not uploaded", http.StatusMethodNotAllowed)
	case !putPreconditionsHold(r, n.exists, n.etag()):
		http.Error(w, "Precondition failed", http.StatusPreconditionFailed)
	case n.exists && mayNotOverwrite(r):
		http.Error(w, errNoOverwrite, http.StatusForbidden)
	default:
		return true
	}
	return false
}

// remember remembers an upload of so many bytes
func (h *WebDAVHandler) remember(r *http.Request, n *nullRequest, size int64, sums digest.Set) (replaced bool, err error) {
	n.upload = yolo.Upload{Size: size, Adler32: binary.BigEndian.Uint32(sums[digest.Adler]), ModTime: time.Now()}
	return h.yolo.uploads.Add(n.root, n.path, n.upload, !mayNotOverwrite(r))
}

// nullPut takes an upload, as handlePut does, but for storing it
func (h *WebDAVHandler) nullPut(w http.ResponseWriter, r *http.Request, n *nullRequest) {
	ctx := r.Context()
	if r.Header.Get("Content-Range") != "" {
		http.Error(w, "Partial PUT (Content-Range) is not supported", http.StatusBadRequest)
		return
	}
	expected, _, ok := expectedDigests(w, r)
	if !ok || !mayUpload(w, r, n) {
		return
	}
	if err := h.yolo.limits.CheckUpload(n.file, r.ContentLength); err != nil {
		refuseYolo(w, r, http.StatusRequestEntityTooLarge, err.Error())
		return
	}

	// The end of the request's context ends an upload that waits for its client
	rc := http.NewResponseController(w)
	defer onEnd(ctx, func() { rc.SetReadDeadline(time.Now()) })()
	hasher := digest.NewHasher(append([]string{digest.Adler}, expected.Algorithms()...)...)
	size, err, _ := digest.Copy(io.Discard, n.t.Receive(ctx, r.Body), hasher)
	switch {
	case err == nil:
	case n.t.Stopped() != nil || errors.Is(context.Cause(ctx), yolo.ErrTime):
		return // dropped
	case errors.Is(err, yolo.ErrSize):
		refuseYolo(w, r, http.StatusRequestEntityTooLarge, err.Error())
		return
	default:
		slog.WarnContext(ctx, "upload aborted", "path", r.URL.Path, "bytes", size, "error", err)
		http.Error(w, "Failed to read request body", http.StatusBadRequest)
		return
	}

	sums := hasher.Sums()
	if alg, bad := digest.Mismatch(expected, sums); bad {
		slog.WarnContext(ctx, "upload does not match its Repr-Digest", "path", r.URL.Path, "algorithm", alg,
			"expected", fmt.Sprintf("%x", expected[alg]), "received", fmt.Sprintf("%x", sums[alg]))
		metrics.ChecksumMismatches.Inc("put")
		http.Error(w, fmt.Sprintf("File not saved: client/server checksum mismatch (%s)", alg), http.StatusPreconditionFailed)
		return
	}
	replaced, err := h.remember(r, n, size, sums)
	if err != nil {
		http.Error(w, errNoOverwrite, http.StatusForbidden)
		return
	}
	n.exists = true
	slog.DebugContext(ctx, "threw away an upload", "path", r.URL.Path, "bytes", size, "adler32", fmt.Sprintf("%x", sums[digest.Adler]))
	metrics.UploadBytes.Add(size)
	w.Header().Set("ETag", n.etag())
	w.Header().Set("Repr-Digest", digest.FormatReprDigest(sums))
	if replaced {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

// nullPull copies a file from another server, and throws it away
func (h *WebDAVHandler) nullPull(w http.ResponseWriter, r *http.Request, n *nullRequest) {
	job, ok := h.newTPCJob(w, r, n.target)
	if !ok || !mayUpload(w, r, n) {
		return
	}
	if n.exists && r.Header.Get("Overwrite") == "F" {
		http.Error(w, "Destination exists and Overwrite is F", http.StatusPreconditionFailed)
		return
	}
	job.Mode = tpc.Pull
	job.Name, _ = davreq.Strip(n.path)
	job.Receive = n.t.Receive
	job.Received = func(size int64, sums digest.Set) error {
		_, err := h.remember(r, n, size, sums)
		return err
	}
	h.TPC.Serve(w, r, job)
}
