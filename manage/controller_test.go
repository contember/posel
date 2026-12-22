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
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/contember/posel/core"
	_ "github.com/contember/posel/modules/bearer"
	_ "github.com/contember/posel/modules/identity"
)

type instance struct {
	*Controller
	path string
	logs *strings.Builder
}

func newInstance(t *testing.T, path string) *instance {
	t.Helper()
	i := &instance{path: path, logs: &strings.Builder{}}
	log := slog.New(slog.NewTextHandler(i.logs, nil))
	app, err := core.New(core.Config{}, log)
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if i.Controller, err = NewController(app, store, nil, log); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close(); app.Close() })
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

func (i *instance) lastAudit(t *testing.T) AuditRecord {
	t.Helper()
	list, err := i.store.AuditLog(Page{Limit: 1})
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
	if _, err := i.apply(spec(t, "shop", "shop.example.com"), 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := i.suspend(suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "olga"); err != nil {
		t.Fatal(err)
	}
	// What apply does up to the commit.
	next := spec(t, "shop", "api.example.com")
	list, err := i.store.Suspensions()
	if err != nil {
		t.Fatal(err)
	}
	for n := range list {
		list[n].Follow(next)
	}
	if _, err := i.store.Put(next, list, 1, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if err := i.store.Close(); err != nil {
		t.Fatal(err)
	}
	i = newInstance(t, path)
	if err := i.Restore(); err != nil {
		t.Fatal(err)
	}
	if running, _ := i.app.Active(); running != 2 || !i.stopped(t, "shop") {
		t.Fatalf("revision %d, stopped %v", running, i.stopped(t, "shop"))
	}
	if _, err := i.apply(spec(t, "store", "api.example.com"), 2, "ann", 0); err != nil {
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
	if _, err := i.apply(good, 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	want("apply", "ok")
	_, err := i.apply(spec(t, "shop", "api.example.com"), 5, "ann", 0)
	want("apply", "conflict")
	var p *problem
	if !errors.As(err, &p) || p.status != http.StatusConflict {
		t.Error(err)
	}
	_, _ = i.apply(good, 5, "ann", 1)
	want("rollback", "conflict")
	bad := spec(t, "shop", "shop.example.com")
	bad.Upstreams["shop"].Auth = append(bad.Upstreams["shop"].Auth, []byte(`{"module":"bearer","token":"vault://x"}`))
	if _, err := i.apply(bad, 1, "ann", 0); err == nil {
		t.Error("an unknown store was accepted")
	}
	want("apply", "invalid")

	x, err := i.suspend(suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "olga")
	if err != nil {
		t.Fatal(err)
	}
	want("suspend", "ok")
	if r := i.lastAudit(t); r.Actor != "olga" || r.Reason != "incident" || !strings.Contains(r.Target, "upstream/shop as "+x.ID) {
		t.Errorf("got %+v", r)
	}
	if err := i.resume(x.ID, "oto"); err != nil {
		t.Fatal(err)
	}
	want("resume", "ok")
	if r := i.lastAudit(t); r.Actor != "oto" || r.Target != x.ID {
		t.Errorf("got %+v", r)
	}
	if _, err = i.suspend(suspendRequest{Kind: "upstream", Target: "shopp", Reason: "incident"}, "olga"); !errors.As(err, &p) || p.status != http.StatusNotFound {
		t.Errorf("a mistyped name: %v", err)
	}
	want("suspend", "unknown")
	if list, err := i.store.Suspensions(); err != nil || len(list) != 0 {
		t.Errorf("%v %v", list, err)
	}

	// A failing audit is in the log and does not hide why the change was refused.
	if err := i.store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := i.reject(AuditRecord{Actor: "ann", Action: "apply", Result: "invalid"}, http.StatusUnprocessableEntity, "no"); !errors.As(err, &p) || p.text != "no" {
		t.Error(err)
	}
	if !strings.Contains(i.logs.String(), "not in the audit") {
		t.Error("the lost record is not in the log")
	}
	if _, err := i.store.SpecOf(1); err == nil || errors.Is(err, errNoRevision) || errors.Is(err, errUnreadable) {
		t.Errorf("a failure of the store looks like %v", err)
	}
}

// A stored spec that this binary cannot read keeps neither a stop nor its own replacement out.
func TestUnreadableSpecCanBeReplaced(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	broken := spec(t, "shop", "shop.example.com")
	broken.Upstreams["shop"].Origin = "http://shop.example.com"
	if _, err := i.store.Put(broken, nil, 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if err := i.Restore(); err != nil {
		t.Fatal(err)
	}
	x, err := i.suspend(suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "olga")
	if err != nil || x.Warning == "" {
		t.Fatalf("%+v %v", x, err)
	}
	out, err := i.apply(spec(t, "shop", "shop.example.com"), 1, "ann", 0)
	if err != nil || out.Revision != 2 || !slices.ContainsFunc(out.Changes, func(s string) bool { return strings.Contains(s, "no comparison") }) {
		t.Fatalf("%+v %v", out, err)
	}
	if !i.stopped(t, "shop") {
		t.Fatal("the stop is gone")
	}
}

// Stops that lifted themselves do not pile up, and long lists come in pages.
func TestExpiredStopsAndPages(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	if _, err := i.apply(spec(t, "shop", "shop.example.com"), 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute)
	for n := range 250 {
		if err := i.store.Suspend(core.Suspension{ID: fmt.Sprintf("s%03d", n), Kind: "upstream", Target: "shop", Forms: []core.Form{{Name: "shop"}}, By: "olga", Expires: &past}); err != nil {
			t.Fatal(err)
		}
	}
	if list, err := i.store.Suspensions(); err != nil || len(list) != 0 || i.stopped(t, "shop") {
		t.Fatalf("%d in force, %v", len(list), err)
	}
	kept := 0
	if err := i.store.changeSuspensions(AuditRecord{}, func(b *bbolt.Bucket) error { kept = b.Stats().KeyN; return nil }); err != nil {
		t.Fatal(err)
	}
	if kept > 1 {
		t.Errorf("%d expired stops are kept", kept)
	}
	var seen []uint64
	for before := uint64(0); ; {
		list, err := i.store.AuditLog(Page{Before: before, Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		if len(list) == 0 {
			break
		}
		for _, r := range list {
			seen = append(seen, r.Seq)
		}
		before = list[len(list)-1].Seq
	}
	if len(seen) != 252 || seen[0] != 252 || seen[251] != 1 {
		t.Errorf("%d records, first %v", len(seen), seen[:1])
	}
	if list, err := i.store.AuditLog(Page{Before: 9999, Limit: 1}); err != nil || len(list) != 1 || list[0].Seq != 252 {
		t.Errorf("%v %v", list, err)
	}
}

// A stop made while the spec could not be read knows a name only. The first apply after that gives it the rest.
func TestStopWithoutTheSpecSurvivesARename(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	if _, err := i.apply(spec(t, "shop", "shop.example.com"), 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if err := i.store.Suspend(core.Suspension{ID: "x", Kind: "upstream", Target: "shop", By: "olga", Forms: []core.Form{{Name: "shop"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := i.apply(spec(t, "store", "shop.example.com"), 1, "ann", 0); err != nil {
		t.Fatal(err)
	}
	if !i.stopped(t, "store") {
		t.Fatal("the stop lost its target")
	}
}

// A stored stop in a form this binary does not know must not be listed and ignored.
func TestUnknownStopsKeepTheInstanceDown(t *testing.T) {
	for name, raw := range map[string]string{
		"another form": `{"id":"x","kind":"upstream","target":"shop","reason":"r","by":"olga","place":"https://shop.example.com","at":"2026-03-01T00:00:00Z"}`,
		"no forms":     `{"id":"x","kind":"upstream","target":"shop","reason":"r","by":"olga","at":"2026-03-01T00:00:00Z"}`,
		"new field":    `{"id":"x","kind":"upstream","target":"shop","reason":"r","by":"olga","forms":[{"name":"shop"}],"except":"ann","at":"2026-03-01T00:00:00Z"}`,
		"new kind":     `{"id":"x","kind":"trust","target":"shop","reason":"r","by":"olga","forms":[{"name":"shop"}],"at":"2026-03-01T00:00:00Z"}`,
		"no name":      `{"id":"x","kind":"upstream","target":"shop","reason":"r","by":"olga","forms":[{"name":""}],"at":"2026-03-01T00:00:00Z"}`,
	} {
		i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
		if err := i.store.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bSuspensions).Put([]byte("x"), []byte(raw)) }); err != nil {
			t.Fatal(err)
		}
		if err := i.Restore(); err == nil || !strings.Contains(err.Error(), "suspension") {
			t.Errorf("%s: %v", name, err)
		}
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
	store, err := OpenStore(filepath.Join(t.TempDir(), "state.db"))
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
	if _, err := c.apply(s, 0, "ann", 0); err != nil {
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
