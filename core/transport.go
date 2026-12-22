package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.step.sm/crypto/pemutil"
)

func init() { caddy.RegisterModule(new(Transport)) }

// Transport is the last step of Caddy's reverse_proxy: credentials and signatures are added here, after every handler
// and after reverse_proxy's own header changes, so nothing can alter what was signed.
type Transport struct {
	ID string `json:"upstream"`
	Upstream

	app    *App
	origin *url.URL
	auths  []Auth
	cert   *clientCertificate

	mu      sync.Mutex
	current *connections
}

// connections belong to one version of the client certificate.
type connections struct {
	version int
	expires time.Time
	reuse   *http.Transport
	single  *http.Transport
}

type clientCertificate struct{ handles []*Secret }

func (*Transport) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.reverse_proxy.transport.posel", New: func() caddy.Module { return new(Transport) }}
}

func (t *Transport) Provision(ctx caddy.Context) error {
	var err error
	if t.app, err = FromContext(ctx); err != nil {
		return err
	}
	if err = t.app.Network.CheckOrigin(t.Origin); err != nil {
		return err
	}
	if t.origin, err = ParseOrigin(t.Origin); err != nil {
		return err
	}
	if len(t.Auth) > 0 {
		mods, err := ctx.LoadModule(&t.Upstream, "Auth")
		if err != nil {
			return err
		}
		for _, m := range mods.([]any) {
			auth, ok := m.(Auth)
			if !ok {
				return errors.New("the module does not implement Auth")
			}
			t.auths = append(t.auths, auth)
		}
	}
	if t.TLS != nil {
		t.cert = &clientCertificate{}
		refs := []string{t.TLS.Certificate, t.TLS.Key}
		if t.TLS.Passphrase != "" {
			refs = append(refs, t.TLS.Passphrase)
		}
		for _, r := range refs {
			h, err := t.app.Secrets.Open(r)
			if err != nil {
				return err
			}
			t.cert.handles = append(t.cert.handles, h)
		}
	}
	return nil
}

func (t *Transport) Cleanup() error {
	if t.cert != nil {
		for _, h := range t.cert.handles {
			h.Close()
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.current != nil {
		t.current.reuse.CloseIdleConnections()
	}
	return nil
}

// connections returns transports that authenticate with the current certificate. A new certificate gets new ones, so
// no later request can travel on a connection the old one opened.
func (t *Transport) connections(ctx context.Context) (*connections, error) {
	var values []string
	version := 0
	if t.cert != nil {
		var err error
		if values, version, err = GetTogether(ctx, t.cert.handles...); err != nil {
			return nil, FailBeforeSend("credential-unavailable")
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.current == nil || t.current.version != version {
		config := func() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }
		var expires time.Time
		if t.cert != nil {
			pair, err := parsePair(values)
			if err != nil {
				return nil, FailBeforeSend("client-certificate-invalid")
			}
			expires = pair.Leaf.NotAfter
			config = func() *tls.Config {
				c := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
				if t.TLS.Renegotiation {
					c.Renegotiation, c.MaxVersion = tls.RenegotiateOnceAsClient, tls.VersionTLS12
				}
				return c
			}
		}
		timeout := time.Duration(t.AnswerTimeout)
		if timeout == 0 {
			timeout = 30 * time.Second
		}
		if t.current != nil {
			t.current.reuse.CloseIdleConnections()
		}
		t.current = &connections{version, expires, t.app.Network.newTransport(config(), true, timeout), t.app.Network.newTransport(config(), false, timeout)}
	}
	if !t.current.expires.IsZero() && time.Now().After(t.current.expires) {
		return nil, FailBeforeSend("client-certificate-expired")
	}
	return t.current, nil
}

func parsePair(values []string) (tls.Certificate, error) {
	key := []byte(values[1])
	if len(values) > 2 {
		parsed, err := pemutil.ParseKey(key, pemutil.WithPassword([]byte(values[2])))
		if err != nil {
			return tls.Certificate{}, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(parsed)
		if err != nil {
			return tls.Certificate{}, err
		}
		key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	return tls.X509KeyPair([]byte(values[0]), key)
}

// dropped never leave Posel: a caller's own credentials, headers that make some servers read another method or path
// than the one judged, and what describes the inside of our network.
var dropped = map[string]bool{
	"authorization": true, "cookie": true, "proxy-authorization": true, "proxy-connection": true, "connection": true,
	"x-http-method": true, "x-http-method-override": true, "x-method-override": true, "x-original-url": true,
	"x-original-uri": true, "x-rewrite-url": true, "forwarded": true, "via": true, "x-real-ip": true, "early-data": true,
	"traceparent": true, "tracestate": true, "baggage": true, "expect": true, "accept-encoding": true, "te": true,
	"trailer": true, "transfer-encoding": true, "upgrade": true, "keep-alive": true, "content-length": true, "host": true,
}

// foldHeader joins the spellings that servers behind a CGI-like interface cannot tell apart.
func foldHeader(name string) string { return strings.ReplaceAll(strings.ToLower(name), "_", "-") }

func (t *Transport) outgoingHeader(in http.Header) http.Header {
	owned := map[string]bool{}
	for _, a := range t.auths {
		headers, _ := a.Owns()
		for _, h := range headers {
			owned[foldHeader(h)] = true
		}
	}
	out := http.Header{}
	for name, values := range in {
		f := foldHeader(name)
		if dropped[f] || owned[f] || strings.HasPrefix(f, "x-forwarded-") || strings.HasPrefix(f, "x-posel-") {
			continue
		}
		out[name] = slices.Clone(values)
	}
	// A compressed answer could carry a credential past the mask.
	out.Set("Accept-Encoding", "identity")
	return out
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	d, ok := req.Context().Value(decisionKey{}).(*Decision)
	if !ok || d.Upstream != t.ID {
		return nil, Refuse("no-decision")
	}
	if req.Method != d.Method || req.URL.RequestURI() != d.Target.Raw {
		return nil, Refuse("changed-after-decision")
	}
	call := &Call{Decision: d, Header: t.outgoingHeader(req.Header), Body: d.Body}
	for _, a := range t.auths {
		_, query := a.Owns()
		for _, name := range query {
			if slices.ContainsFunc(d.Target.Query, func(p Param) bool { return strings.EqualFold(p.Name, name) }) {
				return nil, Refuse("query-refused")
			}
		}
	}
	for _, a := range t.auths {
		if err := a.Apply(req.Context(), call); err != nil {
			var f *Failure
			if !errors.As(err, &f) {
				f = FailBeforeSend("credential-unavailable")
			}
			return nil, f
		}
	}
	conns, err := t.connections(req.Context())
	if err != nil {
		return nil, err
	}
	// A token exchange or a slow secret may have taken a while; an operator's stop in the meantime still counts.
	if f := t.app.blocked(d); f != nil {
		return nil, f
	}
	res, err := t.send(req, call, conns)
	if err != nil {
		return nil, err
	}
	return t.answer(call, res)
}

func (t *Transport) send(in *http.Request, call *Call, conns *connections) (*http.Response, error) {
	// The new context carries cancellation but none of reverse_proxy's values: its trace would forward an interim
	// answer's headers unmasked.
	ctx, cancel := context.WithCancel(context.Background())
	stop := context.AfterFunc(in.Context(), cancel)
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }})

	read := call.Method == http.MethodGet || call.Method == http.MethodHead
	// Go repeats a request on a reused connection when its body is absent or replayable. A body that is neither nil
	// nor http.NoBody and has no GetBody is documented to prevent that.
	var body io.ReadCloser = io.NopCloser(onlyReader{bytes.NewReader(call.Body)})
	length := int64(len(call.Body))
	if call.stream {
		body, length = in.Body, in.ContentLength
	} else if length == 0 && !read {
		body = http.NoBody
	}
	out, err := http.NewRequestWithContext(ctx, call.Method, t.origin.String()+call.rawURI(), nil)
	if err != nil {
		cancel()
		return nil, FailBeforeSend("internal")
	}
	out.Header, out.Body, out.ContentLength, out.GetBody = call.Header, body, length, nil

	// A write never uses an idle connection. The vendor may be closing it at that moment, and the outcome would be
	// unknown for no reason.
	transport := conns.single
	if read {
		transport = conns.reuse
	}
	call.sentAt = time.Now()
	res, err := transport.RoundTrip(out)
	call.answerMs = time.Since(call.sentAt).Milliseconds()
	if err != nil {
		stop()
		cancel()
		return nil, classify(in.Context(), err, connected.Load())
	}
	res.Body = &closeHook{ReadCloser: res.Body, after: func() { stop(); cancel() }}
	return res, nil
}

type onlyReader struct{ io.Reader }

type closeHook struct {
	io.ReadCloser
	after func()
}

func (c *closeHook) Close() error {
	defer c.after()
	return c.ReadCloser.Close()
}

// classify needs only one fact to say "not sent": no connection was ever ready to carry the request.
func classify(ctx context.Context, err error, connected bool) *Failure {
	reason := "connection"
	var op *net.OpError
	var timeout net.Error
	var verify *tls.CertificateVerificationError
	switch {
	case errors.Is(err, errAddressRefused):
		reason = "address-refused"
	case errors.As(err, &verify):
		reason = "vendor-certificate"
	case errors.As(err, &op) && op.Op == "remote error":
		// A TLS alert. After a finished handshake it answers the certificate the server asked for later.
		reason = "certificate"
	case errors.Is(err, context.Canceled):
		reason = cutReason(ctx)
	case errors.As(err, &timeout) && timeout.Timeout():
		reason = "timeout"
	}
	if connected {
		return FailAfterSend(reason)
	}
	return FailBeforeSend(reason)
}

const maxReadAnswer = 8 << 20

func (t *Transport) answer(call *Call, res *http.Response) (*http.Response, error) {
	fail := func(reason string) (*http.Response, error) {
		res.Body.Close()
		return nil, FailAfterSend(reason)
	}
	if res.StatusCode == http.StatusSwitchingProtocols {
		return fail("unexpected-upgrade")
	}
	if res.StatusCode == http.StatusUnauthorized {
		for _, a := range t.auths {
			if r, ok := a.(Rejectable); ok {
				r.Rejected(call)
			}
		}
	}
	if e := res.Header.Get("Content-Encoding"); e != "" && !strings.EqualFold(e, "identity") {
		return fail("answer-encoded")
	}
	for name := range res.Header {
		if strings.HasPrefix(strings.ToLower(name), "x-posel-") {
			res.Header.Del(name)
		}
	}
	if !t.PassSetCookies {
		res.Header.Del("Set-Cookie")
	}
	for _, a := range t.auths {
		reader, ok := a.(AnswerReader)
		if !ok {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, maxReadAnswer+1))
		if err != nil {
			return fail("answer-cut")
		}
		if len(body) > maxReadAnswer {
			return fail("answer-too-large")
		}
		changed, err := reader.Answer(call, res, body)
		if err != nil {
			res.Body.Close()
			f := FailAfterSend("answer-refused")
			errors.As(err, &f)
			return nil, f
		}
		if !bytes.Equal(changed, body) && call.Method != http.MethodHead {
			res.ContentLength = int64(len(changed))
			res.Header.Del("Content-Length")
		}
		original := res.Body
		res.Body = &closeHook{ReadCloser: io.NopCloser(bytes.NewReader(changed)), after: func() { original.Close() }}
	}
	patterns := maskPatterns(call.sensitive)
	found := func() { call.masked = true }
	for name, values := range res.Header {
		for i, v := range values {
			if b := []byte(v); maskBytes(b, patterns) {
				found()
				res.Header[name][i] = string(b)
			}
		}
	}
	res.Header.Del("Trailer")
	res.Header.Set(HeaderResult, string(Answered))
	// net/http fills in the trailers of its own response once the body ends; a copy keeps them, unmasked, from passing.
	clean := *res
	clean.Trailer = nil
	clean.Body = newMaskReader(res.Body, patterns, found)
	return &clean, nil
}

var (
	_ http.RoundTripper  = (*Transport)(nil)
	_ caddy.Provisioner  = (*Transport)(nil)
	_ caddy.CleanerUpper = (*Transport)(nil)
)
