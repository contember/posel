package manage

import (
	"context"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/contember/posel/core"
	"github.com/contember/posel/state"
)

type anyone struct{}

func (anyone) Identify(*http.Request) (string, error) { return "web", nil }

func init() { core.Register("identity.test_anyone", func() any { return new(anyone) }) }

// late is a store whose clock is far ahead, so the time limit of every call has passed, and that can lose its writes.
type late struct {
	*state.File
	broken atomic.Bool
}

func (l *late) Reserve(ctx context.Context, r core.Reservation, limit, suspensions int64) error {
	r.Until = time.Now().Add(-time.Minute)
	return l.File.Reserve(ctx, r, limit, suspensions)
}

func (l *late) Settle(ctx context.Context, id, attempt string, o core.Outcome) error {
	if l.broken.Load() {
		return errors.New("the disk is full")
	}
	return l.File.Settle(ctx, id, attempt, o)
}

// Nobody can release what this process still runs or knows the end of, whatever the clock says.
func TestReleaseAgainstTheProcess(t *testing.T) {
	arrived, answer, sent := make(chan struct{}, 9), make(chan struct{}), atomic.Int32{}
	vendor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sent.Add(1)
		arrived <- struct{}{}
		<-answer
		w.WriteHeader(http.StatusOK)
	}))
	defer vendor.Close()
	dir := t.TempDir()
	roots := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: vendor.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	refunds, err := core.ParseSpec([]byte(`
apiVersion: posel/v1
trust: {all: {module: test_anyone}}
principals: {web: {identities: [{trust: all, subject: web}]}}
upstreams:
  shop: {origin: https://example.com, body: {module: json}}
  gone: {origin: https://gone.example.com, body: {module: json}}
grants:
  refund: {principal: web, upstream: shop, method: POST, path: /refunds, fields: {id: {}, amount: {min: 1, max: 100}}, daily: {amount: amount, max: 1000, once: [id]}}
  lost: {principal: web, upstream: gone, method: POST, path: /refunds, fields: {id: {}, amount: {min: 1, max: 100}}, daily: {amount: amount, max: 1000, once: [id]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	var app *core.App
	var store *late
	var c *Controller
	start := func(path string) (stop func()) {
		t.Helper()
		file, err := state.OpenFile(path)
		if err != nil {
			t.Fatal(err)
		}
		store = &late{File: file}
		addresses := map[string]string{"example.com:443": vendor.Listener.Addr().String(), "gone.example.com:443": "127.0.0.1:1"}
		app, err = core.New(core.Config{Ledger: store, Network: &core.Network{Roots: roots, Addresses: addresses, AllowPrivate: []string{"127.0.0.0/8"}}}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		next, err := app.Prepare(refunds)
		if err != nil {
			t.Fatal(err)
		}
		app.Publish(next, 1)
		if c, err = NewController(app, store, nil, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		return func() { app.Close(); _ = file.Close() }
	}
	refund := func(host, id string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://"+host+"/refunds", strings.NewReader(`{"id":"`+id+`","amount":10}`))
		r.RequestURI = "/refunds"
		r.Header.Set("Content-Type", "application/json")
		app.ServeHTTP(w, r)
		return strings.TrimSpace(w.Header().Get(core.HeaderResult) + " " + w.Header().Get(core.HeaderReason))
	}
	find := func(id string) state.Reservation {
		t.Helper()
		l, err := store.Limits(t.Context(), time.Now().UTC().Format(time.DateOnly))
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range l.Reservations {
			if r.About["id"] == id {
				return r
			}
		}
		t.Fatalf("no reservation of %s", id)
		return state.Reservation{}
	}
	release := func(id string) error {
		r := find(id)
		return c.release(t.Context(), r.ID, r.Attempt, "olga", "x")
	}
	refused := func(when, id, why string) {
		t.Helper()
		if err := release(id); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", when, err)
		}
	}
	written := func() {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); app.Unwritten() > 0; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the outcome was never written")
			}
		}
	}
	path := filepath.Join(dir, "state.db")
	stop := start(path)

	done := make(chan string, 1)
	go func() { done <- refund("example.com", "a") }()
	<-arrived
	refused("the call runs", "a", "may still be running")
	store.broken.Store(true)
	close(answer)
	if got := <-done; got != "answered" {
		t.Fatal(got)
	}
	if n := app.Unwritten(); n != 1 {
		t.Errorf("%d unwritten", n)
	}
	refused("done, but not written down", "a", "may still be running")
	if got := refund("gone.example.com", "b"); got != "not-sent connection" {
		t.Fatal(got)
	}
	refused("not done, but not written down", "b", "may still be running")
	if got := refund("gone.example.com", "b"); got != "maybe-sent already-sent" {
		t.Errorf("again before that is written: %s", got)
	}
	store.broken.Store(false)
	written()
	refused("done", "a", "confirmed")
	if r := find("b"); r.Held || r.Outcome != core.NotDone {
		t.Errorf("%+v", r)
	}
	if got := refund("gone.example.com", "b"); got != "not-sent connection" {
		t.Errorf("again after that is written: %s", got)
	}

	// The end of the process is one more chance, and what is lost then is for a person.
	store.broken.Store(true)
	if got := refund("gone.example.com", "c"); got != "not-sent connection" {
		t.Fatal(got)
	}
	store.broken.Store(false)
	stop()
	stop = start(path)
	if r := find("c"); r.Held {
		t.Errorf("%+v", r)
	}
	store.broken.Store(true)
	if got := refund("example.com", "d"); got != "answered" {
		t.Fatal(got)
	}
	stop()
	stop = start(path)
	defer func() { stop() }()
	if err := release("d"); err != nil {
		t.Errorf("a call of a process that is gone: %v", err)
	}
	if got := refund("example.com", "d"); got != "maybe-sent already-sent" || sent.Load() != 2 {
		t.Errorf("a released one: %s, %d sent", got, sent.Load())
	}
}
