package core

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// gate holds a call where its test wants it, whatever happens to its context.
type gate struct {
	reached, open chan struct{}
}

func newGate() *gate { return &gate{make(chan struct{}), make(chan struct{})} }

func (g *gate) pass() {
	close(g.reached)
	<-g.open
}

// atIdentity and atSend are the gates of the running test, nil where nothing holds.
var atIdentity, atSend *gate

type anyone struct{}

func (anyone) Identify(r *http.Request) (string, error) {
	if atIdentity == nil {
		return "web", nil
	}
	close(atIdentity.reached)
	<-r.Context().Done()
	return "", ErrIdentityUnavailable
}

type slowAuth struct{}

func (slowAuth) Owns() []string { return nil }
func (slowAuth) Apply(context.Context, *Call) error {
	if atSend != nil {
		atSend.pass()
	}
	return nil
}

func init() {
	Register("identity.test_anyone", func() any { return new(anyone) })
	Register("auth.test_slow", func() any { return new(slowAuth) })
}

func gated(t *testing.T) *App {
	t.Helper()
	return shop(t, nil, `grants: {close: {principal: web, upstream: shop, method: POST, path: /close}}`)
}

// shop is an app whose vendor nobody can connect to.
func shop(t *testing.T, ledger Ledger, grants string) *App {
	t.Helper()
	t.Cleanup(func() { atIdentity, atSend = nil, nil })
	a, err := New(Config{Ledger: ledger, Network: &Network{Addresses: map[string]string{"shop.example.com:443": "127.0.0.1:1"}, AllowPrivate: []string{"127.0.0.0/8"}}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := ParseSpec([]byte(`
apiVersion: posel/v1
trust: {all: {module: test_anyone}}
principals: {web: {identities: [{trust: all, subject: web}]}}
upstreams: {shop: {origin: https://shop.example.com, auth: [{module: test_slow}], body: {module: json}}}
` + grants))
	if err != nil {
		t.Fatal(err)
	}
	next, err := a.Prepare(spec)
	if err != nil {
		t.Fatal(err)
	}
	a.Publish(next, 1)
	t.Cleanup(a.Close)
	return a
}

func serve(a *App) <-chan *httptest.ResponseRecorder {
	out := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://shop.example.com/close", nil)
		r.RequestURI = "/close" // as a server gives it
		a.ServeHTTP(w, r)
		out <- w
	}()
	return out
}

// The stop is confirmed only after the send is over, however long it takes on the way to the vendor.
func TestStopWaitsForTheSend(t *testing.T) {
	a := gated(t)
	atSend = newGate()
	answer := serve(a)
	<-atSend.reached
	confirmed := make(chan int, 1)
	go func() {
		confirmed <- a.SetSuspensions([]Suspension{{Kind: "upstream", Forms: []Form{{Name: "shop"}}}}, 1)
	}()
	select {
	case <-confirmed:
		t.Fatal("confirmed while the call could still be written")
	case <-time.After(200 * time.Millisecond):
	}
	close(atSend.open)
	if left := <-confirmed; left != 0 {
		t.Errorf("%d calls left", left)
	}
	if w := <-answer; w.Header().Get(HeaderResult) != string(Refused) || w.Header().Get(HeaderReason) != "suspended" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
}

// The process ends while a call waits for the issuer's keys. Its token may be fine, so it is not refused.
func TestStopWhileIdentifying(t *testing.T) {
	a := gated(t)
	atIdentity = newGate()
	answer := serve(a)
	<-atIdentity.reached
	a.Stop()
	if w := <-answer; w.Header().Get(HeaderResult) != string(NotSent) || w.Header().Get(HeaderReason) != "stopping" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
}

// A stop between the vendor's header and ours must not take ours away: the caller would send the call again.
func TestStopLeavesTheHeader(t *testing.T) {
	failed := make(chan error, 1)
	s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancelCause(r.Context())
		cancel(Refuse("suspended"))
		w := &recorder{ResponseWriter: rw, call: "x", connection: http.NewResponseController(rw), patience: time.Second}
		failed <- deliver(ctx, w, &http.Response{StatusCode: 201, Header: http.Header{"X-Vendor": {"1"}}, ContentLength: 5, Body: io.NopCloser(strings.NewReader("12345"))})
		panic(http.ErrAbortHandler)
	}))
	defer s.Close()
	res, err := s.Client().Post(s.URL, "text/plain", nil)
	if err != nil {
		t.Fatalf("the caller saw nothing of the answer: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != 201 || res.Header.Get(HeaderResult) != string(Answered) || res.Header.Get("X-Vendor") != "1" {
		t.Errorf("%s %v", res.Status, res.Header)
	}
	if _, err := io.ReadAll(res.Body); err == nil {
		t.Error("the cut answer looks complete")
	}
	if <-failed == nil {
		t.Error("the call looks finished")
	}
}
