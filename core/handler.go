package core

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

const defaultMaxBody = 64 << 10

var callID = regexp.MustCompile(`^[0-9a-fA-F-]{16,64}$`)

// ServeHTTP is the entry for applications: it identifies the caller, judges the call and only then sends it.
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	d := &Decision{CallID: r.Header.Get(HeaderCall), Method: r.Method}
	if !callID.MatchString(d.CallID) {
		d.CallID = rand.Text()
	}
	rec := &recorder{ResponseWriter: w, call: d.CallID, connection: http.NewResponseController(w), patience: a.callerTimeout, received: r.Body == http.NoBody}
	var failure *Failure
	defer func() {
		cut := recover()
		a.logCall(d, rec, failure, time.Since(start), cut != nil)
		if cut != nil {
			panic(cut)
		}
	}()
	if err := a.serve(rec, r, d); err != nil {
		failure = a.whole(r.Context(), d, AsFailure(err))
		clear(rec.Header())
		if !rec.received {
			// Otherwise the server would wait for the rest of the request before it answers.
			rec.Header().Set("Connection", "close")
		}
		rec.extend()
		writeFailure(rec, failure)
	}
}

// serve returns an error only before the answer has begun.
func (a *App) serve(w *recorder, r *http.Request, d *Decision) error {
	s, f := a.acquire()
	if f != nil {
		return f
	}
	defer s.inUse.Done()
	d.Revision = s.Revision
	ctx, call, done := a.brake.enter(r.Context())
	defer done()

	if r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" || !r.ProtoAtLeast(1, 1) {
		// An HTTP/1.0 caller could not tell a broken answer from a whole one.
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
	a.brake.note(call, d)
	if d.Principal, d.identities, f = s.identify(r.WithContext(ctx)); f != nil {
		// A stop of our own may have ended the wait for the issuer's keys.
		return cmp.Or(cutBefore(ctx), f)
	}
	a.brake.note(call, d)
	if f := a.brake.check(d); f != nil && !s.limited(d) {
		return f
	}
	if f := s.judge(ctx, w, r, u, d); f != nil {
		return f
	}
	// Only now: a suspension may name the grant, and a repeated operation is recognized by its fields.
	if f := a.brake.decide(call, d); f != nil {
		return f
	}
	leave, f := a.pace.enter(u.Origin, u.Calls, time.Now())
	if f != nil {
		return f
	}
	refused := false
	defer func() { leave(refused) }()
	res, err := s.transport(u, d.Grant).send(ctx, call.cancel, d, r.Header)
	call.hush()
	if err != nil {
		refused = AsFailure(err).Result == Refused
		return err
	}
	if err := deliver(ctx, w, res); err != nil {
		d.broken = "answer-broken"
		if errors.Is(err, errTooLarge) {
			d.broken = answerTooLarge
		}
		if ctx.Err() != nil {
			d.broken = CutReason(ctx)
		}
		// The answer has begun and must not look complete, so the caller's connection breaks too.
		panic(http.ErrAbortHandler)
	}
	return nil
}

// judge reads the rest of the request and finds the grant for it.
func (s *Snapshot) judge(ctx context.Context, w *recorder, r *http.Request, u *builtUpstream, d *Decision) *Failure {
	// The server limits how long a request may take. The end of the call must reach a caller that is still sending too.
	release := onEnd(ctx, func() { _ = w.connection.SetReadDeadline(time.Unix(1, 0)) })
	defer release()
	unreadable := func() *Failure {
		// The server ends the context too when reading fails, so only a stop of our own counts here.
		return cmp.Or(cutBefore(ctx), RefuseStatus("body-unreadable", http.StatusBadRequest))
	}
	hasBody, body, err := peek(r)
	if err != nil {
		return unreadable()
	}
	names, miss := s.candidates(&Request{Principal: d.Principal, Upstream: d.Upstream, Method: r.Method, Target: d.Target, HasBody: hasBody})
	if len(names) == 0 {
		return Refuse(miss.Reason)
	}
	chosen := names[0]
	if hasBody {
		if len(r.Header.Values("Content-Encoding")) > 0 || len(r.Header.Values("Content-Type")) != 1 {
			return RefuseStatus("body-unreadable", http.StatusBadRequest)
		}
		raw, err := io.ReadAll(io.LimitReader(body, u.maxBody()+1))
		if err != nil {
			return unreadable()
		}
		w.received = int64(len(raw)) <= u.maxBody()
		v, doc := s.judgeBody(names, u, r.Header.Get("Content-Type"), raw, d.Target)
		switch v.Reason {
		case "":
			chosen, d.Document, d.Body = v.Grant, doc, raw
		case "body-unreadable":
			return RefuseStatus(v.Reason, http.StatusBadRequest)
		case "body-too-large":
			return RefuseStatus(v.Reason, http.StatusRequestEntityTooLarge)
		default:
			d.refusedBy = v.RefusedBy
			return Refuse(v.Reason)
		}
	}
	d.Grant = chosen
	grant := s.Spec.Grants[chosen]
	d.pattern, d.operation = grant.Path, grant.Operation
	d.operationID = strings.Join(r.Header.Values(HeaderOperation), ",")
	if grant.Daily != nil {
		d.limited = grant
	}
	if d.operationID != "" && (grant.Daily == nil || !slices.Contains(grant.Daily.Once, HeaderOperation)) {
		// The application believes that a repeated call would not go out.
		return RefuseStatus("operation-unused", http.StatusBadRequest)
	}
	release()
	if ctx.Err() != nil {
		w.received = false // the connection has met the deadline and is of no more use
		return FailBeforeSend(CutReason(ctx))
	}
	w.received = true
	return nil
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

// recorder adds the call's ID to the answer, remembers the status for the log and bounds how long the caller may take
// to accept a part of the answer.
type recorder struct {
	http.ResponseWriter
	call       string
	status     int
	connection *http.ResponseController
	patience   time.Duration
	// received says that the whole request is here.
	received bool
}

func (r *recorder) WriteHeader(status int) {
	r.status = status
	r.Header().Set(HeaderCall, r.call)
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) extend() { _ = r.connection.SetWriteDeadline(time.Now().Add(r.patience)) }

// logCall counts the call and writes one line about it. It names our own IDs only: no path, query, header or body.
func (a *App) logCall(d *Decision, rec *recorder, f *Failure, took time.Duration, cut bool) {
	result, reason := Answered, d.broken
	if f != nil {
		result, reason = f.Result, f.Reason
	} else if cut && reason == "" {
		result, reason = MaybeSent, "internal"
	}
	a.tally.count(d.origin, result, reason, rec.status, d.CallID, time.Now())
	fields := []any{
		slog.String("call", d.CallID), slog.Int("revision", d.Revision), slog.String("principal", d.Principal),
		slog.String("upstream", d.Upstream), slog.String("grant", d.Grant), slog.String("result", string(result)),
		slog.String("reason", reason), slog.Int("status", rec.status), slog.Int64("ms", took.Milliseconds()),
	}
	if d.refusedBy != nil {
		fields = append(fields, slog.Any("refusedBy", d.refusedBy))
	}
	if !d.sentAt.IsZero() {
		fields = append(fields, slog.Int64("vendorMs", d.answerMs))
	}
	if cut {
		fields = append(fields, slog.Bool("cut", true))
	}
	a.log.Info("call", fields...)
	if d.masked {
		a.log.Error("a vendor echoed a credential; it did not get to the caller", "upstream", d.Upstream, "call", d.CallID)
	}
}
