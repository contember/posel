package core

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	defaultMaxBody = 64 << 10
	bodyTimeout    = 30 * time.Second
)

var callID = regexp.MustCompile(`^[0-9a-fA-F-]{16,64}$`)

// ServeHTTP is the entry for applications: it identifies the caller, judges the call and only then sends it.
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	d := &Decision{CallID: r.Header.Get(HeaderCall), Method: r.Method}
	if !callID.MatchString(d.CallID) {
		d.CallID = rand.Text()
	}
	rec := &recorder{ResponseWriter: w, call: d.CallID}
	var failure *Failure
	defer func() {
		cut := recover()
		a.logCall(d, rec, failure, time.Since(start), cut != nil)
		if cut != nil {
			panic(cut)
		}
	}()
	if err := a.serve(rec, r, d); err != nil {
		failure = AsFailure(err)
		writeFailure(rec, failure)
	}
}

// serve returns an error only before the answer has begun.
func (a *App) serve(w http.ResponseWriter, r *http.Request, d *Decision) error {
	s, f := a.acquire()
	if f != nil {
		return f
	}
	defer s.inUse.Done()
	d.Revision = s.Revision

	if r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" {
		return Refuse("protocol-refused")
	}
	// A header named in Connection is meant for us alone, so passing it on would be wrong and dropping it a surprise.
	for _, line := range r.Header.Values("Connection") {
		for name := range strings.SplitSeq(line, ",") {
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
	d.origin = u.Origin
	if d.Principal, d.identities, f = s.identify(r); f != nil {
		return f
	}

	// Lifted once the body is here: later it would end a long answer.
	connection := http.NewResponseController(w)
	_ = connection.SetReadDeadline(time.Now().Add(bodyTimeout))
	hasBody, body, err := peek(r)
	if err != nil {
		return RefuseStatus("body-unreadable", http.StatusBadRequest)
	}
	names, miss := s.candidates(&Request{Principal: d.Principal, Upstream: name, Method: r.Method, Target: target, HasBody: hasBody})
	if len(names) == 0 {
		return Refuse(miss.Reason)
	}
	if f := a.brake.check(d); f != nil {
		return f
	}
	d.Grant = names[0]
	if hasBody {
		if d.Grant, f = s.readBody(u, names, r.Header, body, d); f != nil {
			return f
		}
	}
	_ = connection.SetReadDeadline(time.Time{})
	d.pattern = s.Spec.Grants[d.Grant].Path
	ctx, done := a.brake.track(r.Context(), d)
	defer done()
	// Judged again with the grant known: a suspension may name the grant.
	if f := a.brake.check(d); f != nil {
		return f
	}
	res, err := u.transport.send(ctx, d, r.Header)
	if err != nil {
		return err
	}
	deliver(w, res)
	return nil
}

func (s *Snapshot) readBody(u *builtUpstream, names []string, header http.Header, body io.Reader, d *Decision) (string, *Failure) {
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
	v := s.judgeBody(names, doc)
	if !v.Allowed() {
		return "", Refuse(v.Reason)
	}
	d.Document, d.Body = doc, raw
	return v.Grant, nil
}

// peek finds out whether there is a body, also when no length was announced.
func peek(r *http.Request) (bool, io.Reader, error) {
	if r.ContentLength >= 0 {
		return r.ContentLength > 0, r.Body, nil
	}
	first := make([]byte, 1)
	if n, err := io.ReadFull(r.Body, first); n == 0 {
		if errors.Is(err, io.EOF) {
			err = nil
		}
		return false, nil, err
	}
	return true, io.MultiReader(bytes.NewReader(first), r.Body), nil
}

// recorder adds the call's ID to the answer and remembers the status for the log.
type recorder struct {
	http.ResponseWriter
	call   string
	status int
}

func (r *recorder) WriteHeader(status int) {
	r.status = status
	r.Header().Set(HeaderCall, r.call)
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// logCall writes one line per call. It names our own IDs only: no path, query, header or body.
func (a *App) logCall(d *Decision, rec *recorder, f *Failure, took time.Duration, cut bool) {
	result, reason := Answered, ""
	if f != nil {
		result, reason = f.Result, f.Reason
	}
	fields := []any{
		slog.String("call", d.CallID), slog.Int("revision", d.Revision), slog.String("principal", d.Principal),
		slog.String("upstream", d.Upstream), slog.String("grant", d.Grant), slog.String("result", string(result)),
		slog.String("reason", reason), slog.Int("status", rec.status), slog.Int64("ms", took.Milliseconds()),
	}
	if !d.sentAt.IsZero() {
		fields = append(fields, slog.Int64("vendorMs", d.answerMs))
	}
	if cut {
		fields = append(fields, slog.Bool("cut", true))
	}
	a.log.Info("call", fields...)
	if d.masked {
		a.log.Error("a vendor echoed a credential; it was masked", "upstream", d.Upstream, "call", d.CallID)
	}
}
