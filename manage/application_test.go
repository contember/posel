package manage

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/contember/posel/core"
	"github.com/contember/posel/state"
)

var acting = &core.Stated{Operation: "op-17", Operator: core.StatedOperator{ID: "u-1", Name: "Alice Example"}}

func (i *instance) want(t *testing.T, err error, status int) {
	t.Helper()
	var p *problem
	if !errors.As(err, &p) || p.status != status {
		t.Fatalf("got %v, want %d", err, status)
	}
}

func (i *instance) withShop(t *testing.T) *instance {
	t.Helper()
	if _, err := i.apply(t.Context(), spec(t, "shop", "shop.example.com"), 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	return i
}

func TestApplicationStatesWhoAsks(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db")).withShop(t)
	long := strings.Repeat("x", maxStated+1)
	for name, s := range map[string]*core.Stated{
		"nothing":      nil,
		"no operation": {Operator: acting.Operator},
		"no id":        {Operation: "op", Operator: core.StatedOperator{Name: "Alice"}},
		"a blank name": {Operation: "op", Operator: core.StatedOperator{ID: "u-1", Name: " "}},
		"a long name":  {Operation: "op", Operator: core.StatedOperator{ID: "u-1", Name: long}},
	} {
		_, err := i.suspendAs(t.Context(), "shop", applicationSuspendRequest{Reason: "incident", Stated: s}, "page")
		if err == nil {
			t.Fatal(name)
		}
		i.want(t, err, http.StatusBadRequest)
		i.want(t, i.resumeAs(t.Context(), "x", s, "page"), http.StatusBadRequest)
	}
	_, err := i.suspendAs(t.Context(), "shop", applicationSuspendRequest{Stated: acting}, "page")
	i.want(t, err, http.StatusBadRequest)
	if i.stopped(t, "shop") {
		t.Error("a refused request stopped something")
	}
	_, err = i.suspendAs(t.Context(), strings.Repeat("&", 100), applicationSuspendRequest{Reason: "incident", Stated: acting}, "page")
	i.want(t, err, http.StatusBadRequest)
	_, err = i.suspendAs(t.Context(), "shopp", applicationSuspendRequest{Reason: "incident", Stated: acting}, "page")
	i.want(t, err, http.StatusNotFound)
	if r := i.lastAudit(t); r.Result != "unknown" || r.Stated == nil || *r.Stated != *acting {
		t.Errorf("%+v", r)
	}
	if strings.Contains(i.logs.String(), "an application changed") {
		t.Error(i.logs)
	}
}

// An application ends neither a person's stop nor another application's, and the attempt is in the audit.
func TestApplicationEndsOnlyItsOwn(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db")).withShop(t)
	// The names are the same on purpose: only a certificate made this one.
	person, err := i.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "page")
	if err != nil {
		t.Fatal(err)
	}
	other, err := i.suspendAs(t.Context(), "shop", applicationSuspendRequest{Reason: "incident", Stated: acting}, "other")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{person.ID, other.ID} {
		i.want(t, i.resumeAs(t.Context(), id, acting, "page"), http.StatusForbidden)
		if r := i.lastAudit(t); r.Actor != "page" || r.Result != "forbidden" || r.Target != id || r.Stated == nil {
			t.Errorf("%+v", r)
		}
	}
	if err := i.resume(t.Context(), other.ID, "olga"); err != nil {
		t.Fatal(err)
	}
	if r := i.lastAudit(t); r.Stated != nil || !i.stopped(t, "shop") {
		t.Errorf("%+v", r)
	}
}

// A program in wrong hands sends many requests. None of them stands in line before a person's stop, and what they leave
// is bounded for all applications together.
func TestApplicationsLeaveRoomForPeople(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db")).withShop(t)
	ask := func(by string) error {
		_, err := i.suspendAs(t.Context(), "shop", applicationSuspendRequest{Reason: "incident", Stated: acting}, by)
		return err
	}
	for n := range state.MaxStated {
		if err := ask([]string{"page", "other"}[n%2]); err != nil {
			t.Fatal(err)
		}
	}
	i.want(t, ask("page"), http.StatusConflict)
	if r := i.lastAudit(t); r.Result != "conflict" || r.Stated == nil {
		t.Errorf("%+v", r)
	}
	person, err := i.suspend(t.Context(), suspendRequest{Kind: "upstream", Target: "shop", Reason: "incident"}, "olga")
	if err != nil {
		t.Fatal(err)
	}
	// One request of an application is under way.
	i.acting.Lock()
	defer i.acting.Unlock()
	i.want(t, ask("other"), http.StatusTooManyRequests)
	i.want(t, i.resumeAs(t.Context(), person.ID, acting, "page"), http.StatusTooManyRequests)
	if err := i.resume(t.Context(), person.ID, "olga"); err != nil {
		t.Error(err)
	}
}

// A refused request writes to the audit, so it may not stand in line before a person either.
func TestForbiddenRequestsOfApplicationsLeaveRoomForPeople(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db")).withShop(t)
	i.identity, i.callers = anyone{}, map[string][]string{"web": {Suspender}}
	ask := func(person ...*url.URL) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/suspensions", strings.NewReader("{}"))
		if len(person) > 0 {
			r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}, PeerCertificates: []*x509.Certificate{{URIs: person}}}
		}
		i.Handler().ServeHTTP(w, r)
		return w.Code
	}
	for range 2 {
		if status := ask(); status != http.StatusForbidden {
			t.Fatal(status)
		}
	}
	before := i.lastAudit(t)
	if before.Actor != "web" || before.Result != "forbidden" {
		t.Errorf("%+v", before)
	}
	i.acting.Lock()
	defer i.acting.Unlock()
	if status := ask(); status != http.StatusTooManyRequests {
		t.Error(status)
	}
	if r := i.lastAudit(t); r.Seq != before.Seq {
		t.Errorf("%+v", r)
	}
	// A person's refusal does not wait for them and is not lost.
	if status := ask(&url.URL{Scheme: "spiffe", Host: "example.org", Path: "/people/vera"}); status != http.StatusForbidden {
		t.Error(status)
	}
	if r := i.lastAudit(t); r.Actor != "spiffe://example.org/people/vera" || r.Result != "forbidden" {
		t.Errorf("%+v", r)
	}
}

// forgetful makes a change and loses the answer.
type forgetful struct{ state.Store }

func (f forgetful) Suspend(ctx context.Context, x core.Suspension, revision int) error {
	if err := f.Store.Suspend(ctx, x, revision); err != nil {
		return err
	}
	return context.DeadlineExceeded
}

func (f forgetful) Resume(ctx context.Context, id, by string, stated *core.Stated) error {
	if err := f.Store.Resume(ctx, id, by, stated); err != nil {
		return err
	}
	return context.DeadlineExceeded
}

// The alarm must know of a change that may have been made, and not of one that was never tried.
func TestUncertainChangeIsAnnounced(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db")).withShop(t)
	good := i.store
	ask := func() error {
		_, err := i.suspendAs(t.Context(), "shop", applicationSuspendRequest{Reason: "incident", Stated: acting}, "page")
		return err
	}
	i.store = &ailing{Store: good, active: context.DeadlineExceeded}
	if err := ask(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if logs := i.logs.String(); strings.Contains(logs, "an application changed") {
		t.Error(logs)
	}
	i.store = forgetful{good}
	if err := ask(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	list, _, err := good.Suspensions(t.Context())
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	if err := i.resumeAs(t.Context(), list[0].ID, acting, "page"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	for _, action := range []string{"suspend", "resume"} {
		found := false
		for line := range strings.SplitSeq(i.logs.String(), "\n") {
			found = found || strings.Contains(line, "an application changed a suspension") && strings.Contains(line, "action="+action) && strings.Contains(line, "result=unknown")
		}
		if !found {
			t.Errorf("%s is not announced:\n%s", action, i.logs)
		}
	}
}
