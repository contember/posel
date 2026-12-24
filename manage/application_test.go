package manage

import (
	"context"
	"errors"
	"net/http"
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

func TestApplicationCannotFillTheState(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db")).withShop(t)
	ask := func(by string) error {
		_, err := i.suspendAs(t.Context(), "shop", applicationSuspendRequest{Reason: "incident", Stated: acting}, by)
		return err
	}
	for range maxHeld {
		if err := ask("page"); err != nil {
			t.Fatal(err)
		}
	}
	i.want(t, ask("page"), http.StatusConflict)
	if r := i.lastAudit(t); r.Result != "conflict" {
		t.Errorf("%+v", r)
	}
	if err := ask("other"); err != nil {
		t.Error(err)
	}
}

// forgetful stores a stop and loses the answer.
type forgetful struct{ state.Store }

func (f forgetful) Suspend(ctx context.Context, x core.Suspension, revision int) error {
	if err := f.Store.Suspend(ctx, x, revision); err != nil {
		return err
	}
	return context.DeadlineExceeded
}

func TestUncertainChangeIsAnnounced(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db")).withShop(t)
	i.store = forgetful{i.store}
	if _, err := i.suspendAs(t.Context(), "shop", applicationSuspendRequest{Reason: "incident", Stated: acting}, "page"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if logs := i.logs.String(); !strings.Contains(logs, "an application changed a suspension") || !strings.Contains(logs, "result=unknown") {
		t.Error(logs)
	}
}
