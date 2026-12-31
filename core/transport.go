package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// transport is the last step of a call: it writes the vendor's request anew from the decision, adds the credentials
// and sends it once.
type transport struct {
	app      *App
	origin   *url.URL
	auths    []Auth
	refusals []int
	types    []string
	binary   *BinaryAnswers
	// A write never uses an idle connection. The vendor may be closing it at that moment, and the outcome would be
	// unknown for no reason.
	reads, writes *http.Transport
	// readers need the whole answer before the caller gets any of it.
	readers []AnswerReader
	// presents says that a client certificate goes with every call.
	presents bool
	timeout  time.Duration
}

func newTransport(ctx *Context, u *Upstream, credentials []json.RawMessage) (*transport, error) {
	if err := ctx.App.Network.CheckOrigin(u.Origin); err != nil {
		return nil, err
	}
	origin, err := ParseOrigin(u.Origin)
	if err != nil {
		return nil, err
	}
	timeout := 30 * time.Second
	if u.AnswerTimeout != nil {
		timeout = time.Duration(*u.AnswerTimeout)
	}
	t := &transport{app: ctx.App, origin: origin, refusals: u.Refusals, types: u.AnswerTypes, binary: u.BinaryAnswers, timeout: timeout, reads: ctx.App.Network.newTransport(true), writes: ctx.App.Network.newTransport(false)}
	owners := map[string]bool{}
	for _, raw := range credentials {
		auth, err := load[Auth](ctx, "auth", raw)
		if err != nil {
			return nil, err
		}
		for _, name := range auth.Owns() {
			if owners[foldHeader(name)] {
				return nil, fmt.Errorf("auth: two modules set the header %s", name)
			}
			owners[foldHeader(name)] = true
		}
		t.auths = append(t.auths, auth)
		if reader, ok := auth.(AnswerReader); ok {
			if t.binary != nil {
				return nil, errors.New("binaryAnswers: a module of auth reads the answers as text")
			}
			t.readers = append(t.readers, reader)
		}
		if certificate, ok := auth.(TLSAuth); ok {
			if t.presents {
				return nil, errors.New("auth: two modules set the client certificate")
			}
			t.presents = true
			certificate.ConfigureTLS(t.reads.TLSClientConfig)
			certificate.ConfigureTLS(t.writes.TLSClientConfig)
		}
	}
	return t, nil
}

func (t *transport) close() { t.reads.CloseIdleConnections() }

// passed are the caller's headers that reach a vendor. Some vendors choose the account, the operation or the method by
// a header, and no rule would have judged it. Range is not here: a credential the vendor echoes could be read in two
// halves, and the mask would know neither.
var passed = map[string]bool{
	"accept": true, "accept-language": true, "content-type": true, "content-language": true,
	"idempotency-key": true, "if-match": true, "if-none-match": true, "if-modified-since": true, "if-unmodified-since": true,
	"user-agent": true,
}

// foldHeader joins the spellings that servers behind a CGI-like interface cannot tell apart.
func foldHeader(name string) string { return strings.ReplaceAll(strings.ToLower(name), "_", "-") }

func (t *transport) outgoingHeader(in http.Header) http.Header {
	owned := map[string]bool{}
	for _, a := range t.auths {
		for _, h := range a.Owns() {
			owned[foldHeader(h)] = true
		}
	}
	out := http.Header{}
	for name, values := range in {
		if passed[strings.ToLower(name)] && !owned[foldHeader(name)] {
			out[name] = append([]string{}, values...)
		}
	}
	// Go would name itself otherwise.
	if out["User-Agent"] == nil {
		out["User-Agent"] = []string{""}
	}
	// A compressed answer could carry a credential past the mask.
	out.Set("Accept-Encoding", "identity")
	return out
}

// send carries out the decision. The answer's body must be closed; its header is safe to pass on and its body is
// masked. One limit covers everything up to the answer's header, a slow upload included, or up to its end when a module
// must read it whole. It ends the call by cancel.
func (t *transport) send(ctx context.Context, cancel context.CancelCauseFunc, d *Decision, header http.Header) (*http.Response, error) {
	started := time.Now()
	limit := time.AfterFunc(t.timeout, func() { cancel(FailBeforeSend("timeout")) })
	defer limit.Stop()
	call := &Call{Decision: d, Header: t.outgoingHeader(header), Body: d.Body}
	for _, a := range t.auths {
		if err := a.Apply(ctx, call); err != nil {
			var f *Failure
			if ctx.Err() != nil {
				f = FailBeforeSend(CutReason(ctx))
			} else if !errors.As(err, &f) {
				f = FailBeforeSend("credential-unavailable")
			}
			return nil, f
		}
	}
	// The vendor must have time to answer. A write cut in the middle could not be sent again.
	if !reads(d.Method) && time.Since(started) > t.timeout/2 {
		return nil, FailBeforeSend("timeout")
	}
	// A slow secret may have taken a while. The reservation is refused when the stops have changed since this check.
	if f := t.app.brake.check(d); f != nil {
		return nil, f
	}
	settle, f := t.app.reserve(ctx, d, t.timeout)
	if f != nil {
		return nil, f
	}
	res, outcome, err := t.exchange(ctx, call, limit)
	if err != nil && AsFailure(err).Result == NotSent {
		outcome = NotDone
	}
	settle(outcome)
	if err != nil {
		return nil, err
	}
	t.pass(call, res)
	return res, nil
}

// exchange sends the finished call and says what the answer proves. A cut, a timeout and an answer nobody can read
// prove nothing.
func (t *transport) exchange(ctx context.Context, call *Call, limit *time.Timer) (_ *http.Response, outcome Outcome, _ error) {
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }})

	read := reads(call.Method)
	// Go repeats a request on a reused connection when its body is absent or replayable. A body that is neither nil
	// nor http.NoBody and has no GetBody is documented to prevent that.
	var body io.ReadCloser = io.NopCloser(onlyReader{bytes.NewReader(call.Body)})
	if len(call.Body) == 0 && !read {
		body = http.NoBody
	}
	out, err := http.NewRequestWithContext(ctx, call.Method, t.origin.String()+call.Target.Raw, nil)
	if err != nil {
		return nil, Unknown, FailBeforeSend("internal")
	}
	out.Header, out.Body, out.ContentLength, out.GetBody = call.Header, body, int64(len(call.Body)), nil

	connection := t.writes
	if read {
		connection = t.reads
	}
	call.sentAt = time.Now()
	res, err := connection.RoundTrip(out)
	call.answerMs = time.Since(call.sentAt).Milliseconds()
	if err != nil {
		return nil, Unknown, t.classify(ctx, err, connected.Load())
	}
	return t.answer(ctx, call, res, limit)
}

func reads(method string) bool { return method == http.MethodGet || method == http.MethodHead }

type onlyReader struct{ io.Reader }

// classify needs only one fact to say "not sent": no connection was ever ready to carry the request.
func (t *transport) classify(ctx context.Context, err error, connected bool) *Failure {
	reason := "connection"
	var timeout net.Error
	var alert *net.OpError
	var verify *tls.CertificateVerificationError
	switch {
	case ctx.Err() != nil:
		reason = CutReason(ctx)
	case errors.Is(err, errAddressRefused):
		reason = "address-refused"
	case errors.As(err, &verify):
		reason = "vendor-certificate"
	case t.presents && errors.As(err, &alert) && alert.Op == "remote error" && refusesCertificate[alert.Err.Error()]:
		reason = "client-certificate"
	case errors.As(err, &timeout) && timeout.Timeout():
		reason = "timeout"
	}
	if connected {
		return FailAfterSend(reason)
	}
	return FailBeforeSend(reason)
}

// refusesCertificate are the alerts by which a server refuses a client's certificate, in the words of Go's library. A
// handshake that finds no common cipher ends by the last one too, and Go does not say which of the two it was.
var refusesCertificate = map[string]bool{
	"tls: bad certificate": true, "tls: unsupported certificate": true, "tls: revoked certificate": true, "tls: expired certificate": true,
	"tls: unknown certificate": true, "tls: unknown certificate authority": true, "tls: access denied": true, "tls: certificate required": true,
	"tls: handshake failure": true,
}

// answered are the vendor's headers that reach the application. Any other could carry the credential in a spelling that
// the mask does not know, and the application has no use for it.
var answered = []string{"Content-Type", "Content-Length", "Content-Language", "Date", "Etag", "Last-Modified", "Retry-After"}

// answerType is the one type that every reader takes from this header, or nothing.
func answerType(h http.Header) string {
	types := h.Values("Content-Type")
	if len(types) != 1 {
		return ""
	}
	name, parameters, err := mime.ParseMediaType(types[0])
	// A star is the second way to write a parameter, which readers do not agree on.
	if err != nil || strings.Contains(types[0], "*") || !slices.Contains([]string{"", "utf-8", "us-ascii"}, strings.ToLower(parameters["charset"])) {
		return ""
	}
	return name
}

// shown says whether the application gets the body of an answer with this header.
func (t *transport) shown(h http.Header) bool {
	name := answerType(h)
	return name == "application/json" || strings.HasPrefix(name, "application/") && strings.HasSuffix(name, "+json") || slices.Contains(t.types, name)
}

// isFile says whether the answer is a file that passes as bytes. An error is never one.
func (t *transport) isFile(res *http.Response) bool {
	return t.binary != nil && res.StatusCode == http.StatusOK && slices.Contains(t.binary.Types, answerType(res.Header))
}

// refusesFile says why a file cannot pass whole. One that ends with the connection looks the same when it was cut.
func (t *transport) refusesFile(method string, res *http.Response) string {
	switch {
	case method == http.MethodHead || !t.isFile(res):
		return ""
	case res.ContentLength > t.binary.MaxBytes:
		return answerTooLarge
	case res.ContentLength < 0 && !slices.Contains(res.TransferEncoding, "chunked"):
		return "answer-without-end"
	}
	return ""
}

// answerWithheld is the reason beside `answered` when the application gets no body.
const answerWithheld = "answer-withheld"

// answerTooLarge is the reason for an answer over its limit.
const answerTooLarge = "answer-too-large"

// maxReadAnswer bounds an answer that a module must see whole.
const maxReadAnswer = 1 << 20

func (t *transport) answer(ctx context.Context, call *Call, res *http.Response, limit *time.Timer) (_ *http.Response, outcome Outcome, _ error) {
	fail := func(reason string) (*http.Response, Outcome, error) {
		res.Body.Close()
		return nil, Unknown, FailAfterSend(reason)
	}
	if res.StatusCode == http.StatusUnauthorized {
		// Before anything can end the call, or the refused token would stay in use.
		for _, a := range t.auths {
			if r, ok := a.(Rejectable); ok {
				r.Rejected(call)
			}
		}
	}
	if res.StatusCode == http.StatusSwitchingProtocols {
		return fail("unexpected-upgrade")
	}
	if e := res.Header.Values("Content-Encoding"); len(e) > 1 || len(e) == 1 && !strings.EqualFold(e[0], "identity") {
		return fail("answer-encoded")
	}
	outcome = Unknown
	if t.readers != nil {
		body, err := io.ReadAll(io.LimitReader(res.Body, maxReadAnswer+1))
		switch {
		case ctx.Err() != nil:
			return fail(CutReason(ctx))
		case err != nil:
			return fail("answer-cut")
		case len(body) > maxReadAnswer:
			return fail(answerTooLarge)
		}
		// From here on the limit must not take away an answer that is already here.
		if !limit.Stop() {
			return fail("timeout")
		}
		res.Body.Close()
		for _, reader := range t.readers {
			var proves Outcome
			if body, proves, err = reader.Answer(ctx, call, res, body); err != nil {
				return nil, Unknown, err
			}
			if proves != Unknown {
				outcome = proves
			}
		}
		res.Body, res.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		res.Header.Set("Content-Length", strconv.Itoa(len(body)))
	} else {
		if !limit.Stop() {
			return fail("timeout")
		}
		// Only here: where a module reads the answer, a status must not overrule what it found, or did not.
		if slices.Contains(t.refusals, res.StatusCode) {
			outcome = NotDone
		} else if res.StatusCode/100 == 2 {
			outcome = Done
		}
		if reason := t.refusesFile(call.Method, res); reason != "" {
			res.Body.Close()
			return nil, outcome, FailAfterSend(reason)
		}
		res.Body = &patient{res.Body, limit, t.timeout}
	}
	return res, outcome, nil
}

// firstPart is as much of a body as is looked at before the status goes out.
const firstPart = 32 << 10

// pass leaves in the answer what the application may see. It waits for the first part of the body, so it comes after
// the outcome is written down.
func (t *transport) pass(call *Call, res *http.Response) {
	secrets := secretsToMask(call.sensitive)
	found := func() { call.masked = true }
	header := http.Header{}
	for _, name := range answered {
		for _, v := range res.Header.Values(name) {
			b := []byte(v)
			masked, suspect := maskBytes(b, secrets)
			if masked {
				found()
			}
			if !suspect && isText(b) {
				header.Add(name, string(b))
			}
		}
	}
	file, shown := t.isFile(res), t.readers != nil || t.shown(res.Header)
	res.Header = header
	// Without its type the application would guess what the file is.
	file = file && header.Get("Content-Type") != ""
	// No body is no secret, so its lack needs no word.
	if res.ContentLength == 0 || call.Method == http.MethodHead || res.StatusCode == http.StatusNoContent || res.StatusCode == http.StatusNotModified {
		return
	}
	if shown || file {
		body := newMaskReader(&textReader{ReadCloser: res.Body}, secrets, found)
		if file {
			body = newFileReader(&boundedReader{res.Body, t.binary.MaxBytes}, secrets, found)
		}
		first := make([]byte, firstPart)
		n, err := body.Read(first)
		if !errors.Is(err, errSuspect) {
			// Any other error comes again with the next read, after the status.
			res.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(first[:n]), body), body}
			return
		}
	}
	res.Body.Close()
	res.Body, res.ContentLength = http.NoBody, 0
	header.Del("Content-Type")
	header.Set("Content-Length", "0")
	header.Set(HeaderReason, answerWithheld)
	call.broken = answerWithheld
}

// patient ends the call when the vendor falls silent in the middle of its answer.
type patient struct {
	io.ReadCloser
	limit   *time.Timer
	timeout time.Duration
}

func (p *patient) Read(b []byte) (int, error) {
	p.limit.Reset(p.timeout)
	defer p.limit.Stop()
	return p.ReadCloser.Read(b)
}

// deliver passes the answer on. The header goes out first and whatever has happened to the call since: a caller that
// saw nothing of an answer may send the call again. A stop ends the body. An answer of unknown length may be a stream,
// so its parts go out as they come.
func deliver(ctx context.Context, w *recorder, res *http.Response) error {
	defer res.Body.Close()
	for name, values := range res.Header {
		w.Header()[name] = values
	}
	w.Header().Set(HeaderResult, string(Answered))
	w.extend()
	w.WriteHeader(res.StatusCode)
	if err := w.connection.Flush(); err != nil {
		return err
	}
	// Only a deadline in the past frees a write to a caller that has stopped reading.
	release := onEnd(ctx, func() { _ = w.connection.SetWriteDeadline(time.Unix(1, 0)) })
	defer release()
	out := &delivery{ctx: ctx, to: w, eager: res.ContentLength < 0}
	if _, err := io.Copy(out, onlyReader{res.Body}); err != nil {
		return err
	}
	if err := out.ready(); err != nil {
		return err
	}
	if err := w.connection.Flush(); err != nil {
		return err
	}
	// The server may still write the end of a stream.
	release()
	w.extend()
	return nil
}

type delivery struct {
	ctx   context.Context
	to    *recorder
	eager bool
}

// ready gives the next write its time. It looks at the context after that, or it could undo the deadline of a call
// that has just ended.
func (d *delivery) ready() error {
	d.to.extend()
	return d.ctx.Err()
}

func (d *delivery) Write(p []byte) (int, error) {
	if err := d.ready(); err != nil {
		return 0, err
	}
	n, err := d.to.Write(p)
	if err == nil && d.eager {
		err = d.to.connection.Flush()
	}
	return n, err
}
