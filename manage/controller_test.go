package manage

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/contember/posel/core"
	_ "github.com/contember/posel/modules/bearer"
	_ "github.com/contember/posel/modules/identity"
	"github.com/contember/posel/state"
)

type instance struct {
	*Controller
	logs *strings.Builder
	file *state.File
}

func newInstance(t *testing.T, path string) *instance {
	t.Helper()
	file, err := state.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	return instanceOver(t, file)
}

// instanceOver shares a store with others, as two processes share a table.
func instanceOver(t *testing.T, file *state.File) *instance {
	t.Helper()
	i := &instance{file: file, logs: &strings.Builder{}}
	log := slog.New(slog.NewTextHandler(i.logs, nil))
	app, err := core.New(core.Config{Ledger: file}, log)
	if err != nil {
		t.Fatal(err)
	}
	if i.Controller, err = NewController(app, i.file, nil, log); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	return i
}

func spec(t *testing.T, upstream, origin string) *core.Spec {
	t.Helper()
	s, err := core.ParseSpec([]byte(fmt.Sprintf(`
apiVersion: posel/v1
trust: {platform: {module: token, issuer: https://issuer.example.com, audience: posel, keys: /none}}
principals: {web: {identities: [{trust: platform, subject: role-web}]}}
upstreams: {%s: {origin: 'https://%s'}}
grants: {read: {principal: web, upstream: %[1]s, method: GET, path: /orders}}
`, upstream, origin)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (i *instance) stopped(t *testing.T, upstream string) bool {
	t.Helper()
	target, f := core.ParseTarget("/orders")
	if f != nil {
		t.Fatal(f)
	}
	v, err := i.app.Explain(&core.Request{Principal: "web", Upstream: upstream, Method: "GET", Target: target}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return v.Reason == "suspended"
}

func (i *instance) lastAudit(t *testing.T) state.AuditRecord {
	t.Helper()
	list, err := i.store.AuditLog(t.Context(), state.Page{Limit: 1})
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	return list[0]
}

// The process ends after a revision was stored and before anything saw it. The revision is in force after the start,
// and the stop already knows its new names.
func TestCrashBetweenCommitAndPublish(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	i := newInstance(t, path)
	if _, err := i.apply(t.Context(), spec(t, "shop", "shop.example.com"), 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := i.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "olga"); err != nil {
		t.Fatal(err)
	}
	// What apply does up to the commit.
	next := spec(t, "shop", "api.example.com")
	list, version, err := i.store.Suspensions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for n := range list {
		list[n].Follow(next)
	}
	if _, err := i.store.Put(t.Context(), state.Change{Spec: next, Suspensions: list, Version: version, Expected: 1, By: "ann"}); err != nil {
		t.Fatal(err)
	}
	if err := i.file.Close(); err != nil {
		t.Fatal(err)
	}
	i = newInstance(t, path)
	if err := i.Restore(t.Context()); err != nil {
		t.Fatal(err)
	}
	if running, _ := i.app.Active(); running != 2 || !i.stopped(t, "shop") {
		t.Fatalf("revision %d, stopped %v", running, i.stopped(t, "shop"))
	}
	if _, err := i.apply(t.Context(), spec(t, "store", "api.example.com"), 2, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if !i.stopped(t, "store") {
		t.Fatal("the stop lost its target")
	}
}

// Every change and every refused one leaves a record that says what it was.
func TestAuditRecords(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	want := func(action, result string) {
		t.Helper()
		if r := i.lastAudit(t); r.Action != action || r.Result != result || r.Actor == "" {
			t.Errorf("got %+v, want %s %s", r, action, result)
		}
	}
	good := spec(t, "shop", "shop.example.com")
	if _, err := i.apply(t.Context(), good, 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	want("apply", "ok")
	_, err := i.apply(t.Context(), spec(t, "shop", "api.example.com"), 5, "ann", 0)
	want("apply", "conflict")
	var p *problem
	if !errors.As(err, &p) || p.status != http.StatusConflict {
		t.Error(err)
	}
	_, _ = i.apply(t.Context(), good, 5, "ann", 1)
	want("rollback", "conflict")
	bad := spec(t, "shop", "shop.example.com")
	bad.Upstreams["shop"].Auth = append(bad.Upstreams["shop"].Auth, []byte(`{"module":"bearer","token":"vault://x"}`))
	if _, err := i.apply(t.Context(), bad, 1, "ann", 0); err == nil {
		t.Error("an unknown store was accepted")
	}
	want("apply", "invalid")

	x, err := i.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "olga")
	if err != nil {
		t.Fatal(err)
	}
	want("suspend", "ok")
	if r := i.lastAudit(t); r.Actor != "olga" || r.Reason != "incident" || !strings.Contains(r.Target, "upstream/shop as "+x.ID) {
		t.Errorf("got %+v", r)
	}
	if err := i.resume(t.Context(), x.ID, "oto"); err != nil {
		t.Fatal(err)
	}
	want("resume", "ok")
	if r := i.lastAudit(t); r.Actor != "oto" || r.Target != x.ID {
		t.Errorf("got %+v", r)
	}
	if _, err = i.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: "shopp", Reason: "incident"}, "olga"); !errors.As(err, &p) || p.status != http.StatusNotFound {
		t.Errorf("a mistyped name: %v", err)
	}
	want("suspend", "unknown")
	if list, _, err := i.store.Suspensions(t.Context()); err != nil || len(list) != 0 {
		t.Errorf("%v %v", list, err)
	}

	// A failing audit is in the log and does not hide why the change was refused.
	if err := i.file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := i.reject(t.Context(), state.AuditRecord{Actor: "ann", Action: "apply", Result: "invalid"}, http.StatusUnprocessableEntity, "no"); !errors.As(err, &p) || p.text != "no" {
		t.Error(err)
	}
	if !strings.Contains(i.logs.String(), "not in the audit") {
		t.Error("the lost record is not in the log")
	}
	if _, _, err := i.current(t.Context()); err == nil || errors.Is(err, errUnreadable) {
		t.Errorf("a failure of the store looks like %v", err)
	}
}

// A stored spec that this binary cannot read keeps neither a stop nor its own replacement out.
func TestUnreadableSpecCanBeReplaced(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	broken := spec(t, "shop", "shop.example.com")
	broken.Upstreams["shop"].Origin = "http://shop.example.com"
	if _, err := i.store.Put(t.Context(), state.Change{Spec: broken, By: "ann"}); err != nil {
		t.Fatal(err)
	}
	if err := i.Restore(t.Context()); err != nil {
		t.Fatal(err)
	}
	x, err := i.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "olga")
	if err != nil || x.Warning == "" {
		t.Fatalf("%+v %v", x, err)
	}
	out, err := i.apply(t.Context(), spec(t, "shop", "shop.example.com"), 1, "ann", 0)
	if err != nil || out.Revision != 2 || !slices.ContainsFunc(out.Changes, func(s string) bool { return strings.Contains(s, "no comparison") }) {
		t.Fatalf("%+v %v", out, err)
	}
	if !i.stopped(t, "shop") {
		t.Fatal("the stop is gone")
	}
}

// A stop made while the spec could not be read knows a name only. The first apply after that gives it the rest.
func TestStopWithoutTheSpecSurvivesARename(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	if _, err := i.apply(t.Context(), spec(t, "shop", "shop.example.com"), 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if err := i.store.Suspend(t.Context(), core.Suspension{ID: "x", Kind: "upstream", Target: "shop", By: "olga", Forms: []core.Form{{Name: "shop"}}}, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := i.apply(t.Context(), spec(t, "store", "shop.example.com"), 1, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if !i.stopped(t, "store") {
		t.Fatal("the stop lost its target")
	}
}

type slowStore struct{}

func (slowStore) Fetch(context.Context, string) ([]byte, error) {
	time.Sleep(400 * time.Millisecond)
	return []byte("value"), nil
}

// A change that takes longer than the server's limit is made, and its author learns that.
func TestSlowChangeIsAnswered(t *testing.T) {
	core.Register("secrets.test_slow", func() any { return new(slowStore) })
	app, err := core.New(core.Config{Providers: map[string]json.RawMessage{"slow": []byte(`{"module":"test_slow"}`)}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenFile(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	const olga = "spiffe://example.org/people/olga"
	c, err := NewController(app, store, map[string][]string{olga: {Operator}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close(); app.Close() })
	s := spec(t, "shop", "shop.example.com")
	s.Upstreams["shop"].Auth = []json.RawMessage{[]byte(`{"module":"bearer","token":"slow://x"}`)}
	if _, err := c.apply(t.Context(), s, 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	handler := c.Handler()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, _ := url.Parse(olga)
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}, PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{who}}}}
		handler.ServeHTTP(w, r)
	}))
	server.Config.WriteTimeout = 200 * time.Millisecond
	server.Start()
	defer server.Close()
	res, err := http.Post(server.URL+"/v1/refresh", "application/json", strings.NewReader(`{"upstream":"shop"}`))
	if err != nil {
		t.Fatalf("the answer is lost: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Error(res.Status)
	}
}
func (i *instance) sees(t *testing.T) {
	t.Helper()
	if err := i.follow(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Two instances over one store: each takes over what the other stored, and a stop meets a spec it was not made for.
func TestInstancesFollowEachOther(t *testing.T) {
	a := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	b := instanceOver(t, a.file)
	if _, err := a.apply(t.Context(), spec(t, "shop", "shop.example.com"), 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	b.sees(t)
	if running, _ := b.app.Active(); running != 1 {
		t.Fatalf("revision %d runs", running)
	}
	if _, err := b.apply(t.Context(), spec(t, "store", "shop.example.com"), 1, "ann", 0); err != nil {
		t.Fatal(err)
	}
	// It has not seen the new name yet, and its stop still learns it.
	x, err := a.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: "store", Reason: "incident"}, "olga")
	if err != nil {
		t.Fatal(err)
	}
	b.sees(t)
	if !b.stopped(t, "store") {
		t.Fatal("the stop of another instance does not hold")
	}
	if _, err := b.apply(t.Context(), spec(t, "store", "api.example.com"), 2, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := b.apply(t.Context(), spec(t, "depot", "api.example.com"), 3, "ann", 0); err != nil {
		t.Fatal(err)
	}
	a.sees(t)
	if running, _ := a.app.Active(); running != 4 || !a.stopped(t, "depot") {
		t.Fatalf("revision %d runs, stopped %v", running, a.stopped(t, "depot"))
	}
	if err := a.resume(t.Context(), x.ID, "olga"); err != nil {
		t.Fatal(err)
	}
	b.sees(t)
	if b.stopped(t, "depot") {
		t.Fatal("a resumed upstream is still stopped elsewhere")
	}

	// A newer binary may store what this one cannot run.
	newer := spec(t, "shop", "shop.example.com")
	newer.Upstreams["shop"].Auth = append(newer.Upstreams["shop"].Auth, []byte(`{"module":"later"}`))
	_, version, err := a.store.Suspensions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.Put(t.Context(), state.Change{Spec: newer, Version: version, Expected: 4, By: "ann"}); err != nil {
		t.Fatal(err)
	}
	b.sees(t)
	b.sees(t)
	if running, _ := b.app.Active(); running != 4 || strings.Count(b.logs.String(), "does not run here") != 1 {
		t.Fatalf("revision %d runs\n%s", running, b.logs)
	}
}

// The stored revision starts by an apply of the same content. The stops that followed its names must come with it.
func TestActivationTakesTheStops(t *testing.T) {
	a := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	b := instanceOver(t, a.file)
	if _, err := a.apply(t.Context(), spec(t, "shop", "shop.example.com"), 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := a.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "olga"); err != nil {
		t.Fatal(err)
	}
	b.sees(t)
	for n, next := range []*core.Spec{spec(t, "store", "shop.example.com"), spec(t, "store", "api.example.com")} {
		if _, err := a.apply(t.Context(), next, n+1, "ann", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.apply(t.Context(), spec(t, "store", "api.example.com"), 3, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if running, _ := b.app.Active(); running != 3 || !b.stopped(t, "store") {
		t.Errorf("revision %d runs, stopped %v", running, b.stopped(t, "store"))
	}
}

// ailing is a store with a part that fails or never answers.
type ailing struct {
	state.Store
	active, stops error
	put           chan struct{}
	before        func()
}

func (s *ailing) Active(ctx context.Context) (*state.Revision, error) {
	if s.before != nil {
		s.before()
	}
	if s.active != nil {
		return nil, s.active
	}
	return s.Store.Active(ctx)
}

func (s *ailing) Suspensions(ctx context.Context) ([]core.Suspension, int64, error) {
	if s.stops != nil {
		return nil, 0, s.stops
	}
	return s.Store.Suspensions(ctx)
}

func (s *ailing) Put(ctx context.Context, _ state.Change) (*state.Revision, error) {
	close(s.put)
	<-ctx.Done()
	return nil, ctx.Err()
}

// Another instance renames and moves a stopped upstream after its stops were read and before the revision is.
func TestRevisionBetweenTwoLooks(t *testing.T) {
	a := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	b := instanceOver(t, a.file)
	if _, err := a.apply(t.Context(), spec(t, "shop", "shop.example.com"), 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := a.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "olga"); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	b.store = &ailing{Store: b.store, before: func() {
		once.Do(func() {
			for n, next := range []*core.Spec{spec(t, "store", "shop.example.com"), spec(t, "store", "api.example.com")} {
				if _, err := a.apply(t.Context(), next, n+1, "ann", 0); err != nil {
					t.Error(err)
				}
			}
		})
	}}
	b.sees(t)
	if running, _ := b.app.Active(); running != 3 || !b.stopped(t, "store") {
		t.Errorf("revision %d runs, stopped %v", running, b.stopped(t, "store"))
	}
}

// Whatever else is broken or hangs, a stop of another instance arrives.
func TestStopsArriveInTrouble(t *testing.T) {
	a := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	b := instanceOver(t, a.file)
	if _, err := a.apply(t.Context(), spec(t, "shop", "shop.example.com"), 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	b.sees(t)
	store := &ailing{Store: b.store, active: errors.New("no answer"), put: make(chan struct{})}
	b.store, b.patience = store, 200*time.Millisecond
	x, err := a.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "olga")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.follow(t.Context()); err == nil || !b.stopped(t, "shop") {
		t.Errorf("the revision cannot be read: %v, stopped %v", err, b.stopped(t, "shop"))
	}
	if err := a.resume(t.Context(), x.ID, "olga"); err != nil {
		t.Fatal(err)
	}
	store.active = nil
	b.sees(t)

	// The caller of this one would wait for ever.
	hangs, began := make(chan error), time.Now()
	go func() {
		_, err := b.apply(context.WithoutCancel(t.Context()), spec(t, "store", "shop.example.com"), 1, "ann", 0)
		hangs <- err
	}()
	<-store.put
	if _, err := a.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "olga"); err != nil {
		t.Fatal(err)
	}
	b.sees(t)
	if !b.stopped(t, "shop") {
		t.Error("a change that hangs holds up the stop")
	}
	if err := <-hangs; !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > 20*time.Second {
		t.Errorf("the change ended after %s: %v", time.Since(began), err)
	}
}

// The state is replaced by an older copy under a running instance, and new changes count up to numbers that it knows.
// Whatever it had seen, a stop that is confirmed holds.
func TestConfirmedStopsHoldAfterARestore(t *testing.T) {
	names := []string{"cards", "mail", "shop"}
	for lost := range 4 {
		path := filepath.Join(t.TempDir(), "state.db")
		i := newInstance(t, path)
		s, err := core.ParseSpec([]byte(`
apiVersion: posel/v1
trust: {platform: {module: token, issuer: https://issuer.example.com, audience: posel, keys: /none}}
principals: {web: {identities: [{trust: platform, subject: role-web}]}}
upstreams: {before: {origin: 'https://before.example.com'}, cards: {origin: 'https://cards.example.com'}, mail: {origin: 'https://mail.example.com'}, shop: {origin: 'https://shop.example.com'}}
grants:
  before: {principal: web, upstream: before, method: GET, path: /orders}
  cards: {principal: web, upstream: cards, method: GET, path: /orders}
  mail: {principal: web, upstream: mail, method: GET, path: /orders}
  shop: {principal: web, upstream: shop, method: GET, path: /orders}
`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := i.apply(t.Context(), s, 0, "ann", 0); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		stop := func(name string) {
			t.Helper()
			if _, err := i.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: name, Reason: "incident"}, "olga"); err != nil {
				t.Fatalf("%d changes lost: %v", lost, err)
			}
		}
		for range lost {
			stop("before")
		}
		if err := os.WriteFile(path+".copy", raw, 0o600); err != nil {
			t.Fatal(err)
		}
		restored, err := state.OpenFile(path + ".copy")
		if err != nil {
			t.Fatal(err)
		}
		defer restored.Close()
		i.store = restored
		for n, name := range names {
			stop(name)
			for _, confirmed := range names[:n+1] {
				if !i.stopped(t, confirmed) {
					t.Errorf("%d changes lost, after stop %d: %s is not stopped", lost, n+1, confirmed)
				}
			}
		}
	}
}

// An instance that is cut off says so for as long as it lasts.
func TestOutageIsRepeated(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	i.store, i.remind = &ailing{Store: i.store, stops: errors.New("no answer")}, 50*time.Millisecond
	ctx, stop := context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer stop()
	i.Follow(ctx, time.Millisecond)
	if n := strings.Count(i.logs.String(), "the state cannot be read"); n < 2 || n > 9 || !strings.Contains(i.logs.String(), "age=") {
		t.Errorf("%d lines\n%s", n, i.logs)
	}
}

// interfering lets another instance act right before a write reaches the store.
type interfering struct {
	state.Store
	before func()
}

func (s *interfering) act() {
	if f := s.before; f != nil {
		s.before = nil
		f()
	}
}

func (s *interfering) Put(ctx context.Context, c state.Change) (*state.Revision, error) {
	s.act()
	return s.Store.Put(ctx, c)
}

func (s *interfering) Suspend(ctx context.Context, x core.Suspension, revision int) error {
	s.act()
	return s.Store.Suspend(ctx, x, revision)
}

// A rename at one instance and a stop at another meet in the middle. The stop covers the new name either way.
func TestStopMeetsApply(t *testing.T) {
	stop := suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}
	start := func(t *testing.T) (a, b *instance, between *interfering) {
		a = newInstance(t, filepath.Join(t.TempDir(), "state.db"))
		b = instanceOver(t, a.file)
		if _, err := a.apply(t.Context(), spec(t, "shop", "shop.example.com"), 0, "ann", 0); err != nil {
			t.Fatal(err)
		}
		b.sees(t)
		between = &interfering{Store: a.store}
		a.store = between
		return a, b, between
	}
	// The origin changes first and the name after it, so only a stop that learned the origin holds.
	rename := func(t *testing.T, i *instance) {
		t.Helper()
		if _, err := i.apply(t.Context(), spec(t, "store", "api.example.com"), 2, "ann", 0); err != nil {
			t.Fatal(err)
		}
		if !i.stopped(t, "store") {
			t.Error("the stop lost its target")
		}
	}
	t.Run("a stop during an apply", func(t *testing.T) {
		a, b, between := start(t)
		between.before = func() {
			if _, err := b.suspend(t.Context(), stop, "olga"); err != nil {
				t.Error(err)
			}
		}
		if _, err := a.apply(t.Context(), spec(t, "shop", "api.example.com"), 1, "ann", 0); err != nil {
			t.Fatal(err)
		}
		rename(t, a)
	})
	t.Run("an apply during a stop", func(t *testing.T) {
		a, b, between := start(t)
		between.before = func() {
			if _, err := b.apply(t.Context(), spec(t, "shop", "api.example.com"), 1, "ann", 0); err != nil {
				t.Error(err)
			}
		}
		if _, err := a.suspend(t.Context(), stop, "olga"); err != nil {
			t.Fatal(err)
		}
		rename(t, b)
	})
	t.Run("two applies", func(t *testing.T) {
		a, b, between := start(t)
		between.before = func() {
			if _, err := b.apply(t.Context(), spec(t, "shop", "api.example.com"), 1, "ann", 0); err != nil {
				t.Error(err)
			}
		}
		var p *problem
		if _, err := a.apply(t.Context(), spec(t, "shop", "other.example.com"), 1, "bob", 0); !errors.As(err, &p) || p.status != http.StatusConflict {
			t.Fatalf("got %v", err)
		}
		if r := a.lastAudit(t); r.Actor != "bob" || r.Result != "conflict" {
			t.Errorf("%+v", r)
		}
		// The same with a file at the start: the second one finds its spec applied.
		if err := a.Fix(t.Context(), spec(t, "shop", "api.example.com")); err != nil {
			t.Fatal(err)
		}
		if running, _ := a.app.Active(); running != 2 {
			t.Errorf("revision %d", running)
		}
	})
}
