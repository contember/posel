package core

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func init() { caddy.RegisterModule(Handler{}) }

// Handler is the entry of the data plane: it identifies, judges and only then hands the call to reverse_proxy.
type Handler struct{ app *App }

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.posel", New: func() caddy.Module { return new(Handler) }}
}

func (h *Handler) Provision(ctx caddy.Context) (err error) {
	h.app, err = FromContext(ctx)
	return err
}

const (
	defaultMaxBody = 64 << 10
	// maxStream bounds a body that is not inspected; it is counted, not held.
	maxStream = 64 << 20
)

var callID = regexp.MustCompile(`^[0-9a-fA-F-]{16,64}$`)

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, _ caddyhttp.Handler) error {
	start := time.Now()
	d := &Decision{CallID: r.Header.Get(HeaderCall), Method: r.Method}
	if !callID.MatchString(d.CallID) {
		d.CallID = rand.Text()
	}
	rec := &recorder{ResponseWriter: w, call: d.CallID}
	var failure *Failure
	defer func() {
		cut := recover()
		h.log(d, rec, failure, time.Since(start), cut != nil)
		if cut != nil {
			panic(cut)
		}
	}()
	err := h.serve(rec, r, d)
	if err == nil && !rec.wrote {
		// Silence would reach the caller as an empty 200.
		err = FailAfterSend("no-answer")
	}
	if err != nil {
		failure = AsFailure(err)
		if !rec.wrote {
			writeFailure(rec, failure)
		}
	}
	// Never an error for Caddy: its error log prints the request's URI and headers.
	return nil
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request, d *Decision) error {
	s, f := h.app.acquire()
	if f != nil {
		return f
	}
	defer s.inUse.Done()
	d.Revision = s.Revision

	if r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" || r.ProtoMajor > 2 {
		return Refuse("protocol-refused")
	}
	// A header named in Connection would be judged here and dropped on the way.
	for _, line := range r.Header.Values("Connection") {
		for _, name := range strings.Split(line, ",") {
			if n := strings.ToLower(strings.TrimSpace(name)); n != "" && n != "close" && n != "keep-alive" {
				return Refuse("protocol-refused")
			}
		}
	}
	target, f := ParseTarget(r.RequestURI)
	if f != nil {
		return f
	}
	d.Target = target
	name, ok := s.hosts[strings.ToLower(strings.TrimSuffix(r.Host, ":443"))]
	if !ok {
		return RefuseStatus("unknown-host", http.StatusMisdirectedRequest)
	}
	d.Upstream = name
	u := s.upstreams[name]
	d.origin, d.place = u.Origin, u.place()
	if d.Principal, d.identities, f = s.identify(r); f != nil {
		return f
	}
	if len(r.Header.Values(HeaderSubject)) > 1 || len(r.Header.Values(HeaderCredential)) > 1 {
		return RefuseStatus("header-repeated", http.StatusBadRequest)
	}
	d.Subject, d.Sealed = r.Header.Get(HeaderSubject), r.Header.Get(HeaderCredential)

	// reverse_proxy logs the headers it is given at debug level.
	for _, name := range []string{"Authorization", "Cookie", HeaderCredential, HeaderSubject} {
		r.Header.Del(name)
	}

	hasBody, body, err := peek(r)
	if err != nil {
		return RefuseStatus("body-unreadable", http.StatusBadRequest)
	}
	q := &Request{Principal: d.Principal, Upstream: name, Method: r.Method, Subject: d.Subject, Target: target, HasBody: hasBody}
	names, miss := s.candidates(q)
	if len(names) == 0 {
		return Refuse(miss.Reason)
	}
	if f := h.app.brake.check(d); f != nil {
		return f
	}
	d.Grant = names[0]
	if hasBody {
		judged := false
		for _, n := range names {
			judged = judged || s.Spec.Grants[n].judgesBody()
		}
		if judged {
			if d.Grant, f = h.readBody(s, u, names, r.Header, body, d); f != nil {
				return f
			}
		} else {
			limit := u.MaxBody
			if limit == 0 {
				limit = maxStream
			}
			if r.ContentLength > limit {
				return RefuseStatus("body-too-large", http.StatusRequestEntityTooLarge)
			}
			r.Body, d.stream = &limitedBody{ReadCloser: body, left: limit}, true
		}
	}
	d.pattern = s.Spec.Grants[d.Grant].Path
	ctx, done := h.app.brake.track(r.Context(), d)
	defer done()
	r = r.WithContext(ctx)
	// Judged again with the grant known: a suspension may name the grant.
	if f := h.app.brake.check(d); f != nil {
		return f
	}
	if u.endpoint != nil {
		w.Header().Set(HeaderResult, string(Answered))
		return u.endpoint.Serve(w, r, d)
	}
	err = u.proxy.ServeHTTP(w, r.WithContext(withDecision(r.Context(), d)), nil)
	var herr caddyhttp.HandlerError
	if errors.As(err, &herr) && herr.Err != nil {
		return herr.Err
	}
	return err
}

func (h *Handler) readBody(s *Snapshot, u *builtUpstream, names []string, header http.Header, body io.Reader, d *Decision) (string, *Failure) {
	if len(header.Values("Content-Encoding")) > 0 || len(header.Values("Content-Type")) != 1 {
		return "", RefuseStatus("body-unreadable", http.StatusBadRequest)
	}
	limit := u.MaxBody
	if limit == 0 {
		limit = defaultMaxBody
	}
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return "", RefuseStatus("body-unreadable", http.StatusBadRequest)
	}
	if int64(len(raw)) > limit {
		return "", RefuseStatus("body-too-large", http.StatusRequestEntityTooLarge)
	}
	doc, err := u.format.Read(header.Get("Content-Type"), raw)
	if err != nil {
		return "", RefuseStatus("body-unreadable", http.StatusBadRequest)
	}
	// Some servers merge the query with the body and let one win.
	for _, p := range d.Target.Query {
		if doc.has(p.Name) {
			return "", Refuse("query-refused")
		}
	}
	var judged []string
	for _, n := range names {
		if s.Spec.Grants[n].judgesBody() {
			judged = append(judged, n)
		}
	}
	v := s.judgeBody(judged, doc)
	if !v.Allowed() {
		return "", Refuse(v.Reason)
	}
	d.Document, d.Body = doc, raw
	return v.Grant, nil
}

// peek finds out whether there is a body, also when no length was announced.
func peek(r *http.Request) (bool, io.ReadCloser, error) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return false, http.NoBody, nil
	}
	if r.ContentLength > 0 {
		return true, r.Body, nil
	}
	first := make([]byte, 1)
	n, err := io.ReadFull(r.Body, first)
	if n == 0 {
		if errors.Is(err, io.EOF) {
			return false, http.NoBody, nil
		}
		return false, nil, err
	}
	return true, struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(first), r.Body), r.Body}, nil
}

type limitedBody struct {
	io.ReadCloser
	left int64
}

func (l *limitedBody) Read(p []byte) (int, error) {
	n, err := l.ReadCloser.Read(p)
	if l.left -= int64(n); l.left < 0 {
		return 0, errors.New("body over the limit")
	}
	return n, err
}

type recorder struct {
	http.ResponseWriter
	call   string
	status int
	wrote  bool
}

func (r *recorder) WriteHeader(status int) {
	if status >= 200 {
		r.status, r.wrote = status, true
		r.Header().Set(HeaderCall, r.call)
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(p []byte) (int, error) {
	if !r.wrote {
		r.WriteHeader(http.StatusOK)
	}
	return r.ResponseWriter.Write(p)
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *recorder) Flush() { _ = http.NewResponseController(r.ResponseWriter).Flush() }

// log writes one line per call. It names our own IDs only: no path, query, header or body.
func (h *Handler) log(d *Decision, rec *recorder, f *Failure, took time.Duration, cut bool) {
	result, reason := Answered, ""
	if f != nil {
		result, reason = f.Result, f.Reason
	}
	fields := []zap.Field{
		zap.String("call", d.CallID), zap.Int("revision", d.Revision), zap.String("principal", d.Principal),
		zap.String("upstream", d.Upstream), zap.String("grant", d.Grant), zap.String("result", string(result)),
		zap.String("reason", reason), zap.Int("status", rec.status), zap.Int64("ms", took.Milliseconds()),
	}
	if !d.sentAt.IsZero() {
		fields = append(fields, zap.Int64("vendorMs", d.answerMs))
	}
	if cut {
		fields = append(fields, zap.Bool("cut", true))
	}
	h.app.access.Info("call", fields...)
	if d.masked {
		h.app.log.Error("a vendor echoed a credential; it was masked", zap.String("upstream", d.Upstream), zap.String("call", d.CallID))
	}
}

var (
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddy.Provisioner           = (*Handler)(nil)
)
