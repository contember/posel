package core

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// The day is the grant's own, on the days when the clocks change too. The total and the operation are recognized by
// what the call does and not by its name or amount.
func TestReservation(t *testing.T) {
	decision := func(merchant, id, amount string) *Decision {
		return &Decision{Method: "POST", Grant: "refund", origin: "https://cards.example.com",
			Document: &Document{Fields: []Field{{Path: "merchant", Value: merchant}, {Path: "id", Value: id}, {Path: "amount", Value: amount}}}}
	}
	grant := &Grant{Path: "/refunds", Daily: &Daily{Amount: "amount", Max: 1000, Once: []string{"id"}, By: []string{"merchant"}, TimeZone: "Europe/Prague"}}
	if err := grant.Daily.prepare(Rules{"merchant": {}, "id": {}, "amount": {}}); err != nil {
		t.Fatal(err)
	}
	take := func(d *Decision, now time.Time) Reservation {
		t.Helper()
		r, f := d.reservation(grant, now, time.Minute)
		if f != nil {
			t.Fatal(f)
		}
		return r
	}
	for at, day := range map[string]string{
		"2026-01-10T22:59:59Z": "2026-01-10",
		"2026-01-10T23:00:00Z": "2026-01-11",
		"2026-07-10T21:59:59Z": "2026-07-10",
		"2026-07-10T22:00:00Z": "2026-07-11",
		"2026-03-28T22:59:59Z": "2026-03-28",
		"2026-03-28T23:00:00Z": "2026-03-29", // 23 hours long
		"2026-03-29T21:59:59Z": "2026-03-29",
		"2026-03-29T22:00:00Z": "2026-03-30",
		"2026-10-24T21:59:59Z": "2026-10-24",
		"2026-10-24T22:00:00Z": "2026-10-25", // 25 hours long
		"2026-10-25T22:59:59Z": "2026-10-25",
		"2026-10-25T23:00:00Z": "2026-10-26",
	} {
		now, err := time.Parse(time.RFC3339, at)
		if err != nil {
			t.Fatal(err)
		}
		r := take(decision("A", "1", "5"), now)
		if r.Day != day || !r.Until.Equal(now.Add(time.Minute)) {
			t.Errorf("%s: day %s, until %s", at, r.Day, r.Until)
		}
	}
	now := time.Now()
	first := take(decision("A", "1", "5"), now)
	renamed := decision("A", "1", "7")
	renamed.Grant = "give-back"
	if again := take(renamed, now); again.ID != first.ID || again.Counter != first.Counter || again.Attempt == first.Attempt || again.Amount != 7 {
		t.Errorf("%+v is not another attempt at %+v", again, first)
	}
	if next := take(decision("A", "2", "5"), now); next.ID == first.ID || next.Counter != first.Counter {
		t.Error("another operation must have its own reservation in the same total")
	}
	// The plan shows no change when only the order of names does, so nothing may depend on it.
	written := func(once, by []string) Reservation {
		g := &Grant{Path: "/refunds", Daily: &Daily{Amount: "amount", Max: 1000, Once: once, By: by}}
		if err := g.Daily.prepare(Rules{"merchant": {}, "id": {}, "amount": {}}); err != nil {
			t.Fatal(err)
		}
		r, f := decision("A", "1", "5").reservation(g, now, time.Minute)
		if f != nil {
			t.Fatal(f)
		}
		return r
	}
	a, b := written([]string{"id", "amount"}, []string{"merchant", "id"}), written([]string{"amount", "id"}, []string{"id", "merchant", "id"})
	if a.ID != b.ID || a.Counter != b.Counter {
		t.Error("the order of names makes another operation or total")
	}
	// The page finds the total of a grant by the same rule.
	spec := &Spec{Upstreams: map[string]*Upstream{"cards": {Origin: "https://cards.example.com"}, "other": {Origin: "https://other.example.com"}}, Grants: map[string]*Grant{}}
	for name, upstream := range map[string]string{"refund": "cards", "elsewhere": "other"} {
		g := *grant
		g.Upstream = upstream
		spec.Grants[name] = &g
	}
	if by, ok := spec.TakesFrom(&first, "refund"); !ok || len(by) != 1 || by["merchant"] != "A" {
		t.Errorf("the grant does not know its own total: %v %v", by, ok)
	}
	if _, ok := spec.TakesFrom(&first, "elsewhere"); ok {
		t.Error("the grant of another vendor claims the total")
	}
	if other := take(decision("B", "1", "5"), now); other.ID == first.ID || other.Counter == first.Counter {
		t.Error("another merchant must have its own total")
	}
	for _, amount := range []string{"0", "-5", "1.5", "", "9223372036854775808"} {
		if _, f := decision("A", "1", amount).reservation(grant, now, time.Minute); f == nil {
			t.Errorf("amount %q was reserved", amount)
		}
	}
	if _, f := decision("A", strings.Repeat("1", maxAbout), "5").reservation(grant, now, time.Minute); f == nil || f.Result != Refused || f.Reason != "operation-too-large" {
		t.Errorf("an operation that may not fit when it is settled: %v", f)
	}
}

// scripted is a store that fails or remembers an earlier attempt, as the test wants.
type scripted struct {
	reserve, look error
	settle        error
	earlier       bool
	taken         []Reservation
	settled       []Outcome
}

func (s *scripted) Reserve(_ context.Context, r Reservation, _, _ int64) error {
	s.taken = append(s.taken, r)
	return s.reserve
}
func (s *scripted) Settle(_ context.Context, _, _ string, o Outcome) error {
	s.settled = append(s.settled, o)
	return s.settle
}
func (s *scripted) Earlier(context.Context, string, string) (bool, error) { return s.earlier, s.look }

// "Nothing was sent" is said about the operation, so only when no earlier attempt can have reached the vendor.
func TestResultSpeaksForTheOperation(t *testing.T) {
	down := errors.New("down")
	stop := []Suspension{{Kind: "upstream", Forms: []Form{{Name: "shop"}}}}
	for name, c := range map[string]struct {
		store   scripted
		stops   []Suspension
		amount  string
		want    string
		settled []Outcome
	}{
		"first attempt":                            {want: "not-sent connection", settled: []Outcome{NotDone}},
		"stopped":                                  {stops: stop, want: "refused suspended"},
		"stopped, there was one before":            {store: scripted{earlier: true}, stops: stop, want: "maybe-sent already-sent"},
		"stopped, the store is down":               {store: scripted{look: down}, stops: stop, want: "maybe-sent state-unavailable"},
		"over the limit":                           {store: scripted{reserve: ErrOverLimit}, want: "refused daily-limit"},
		"stops have changed":                       {store: scripted{reserve: ErrSuspensionsChanged}, want: "refused suspensions-changed"},
		"stops have changed, there was one before": {store: scripted{reserve: ErrSuspensionsChanged, earlier: true}, want: "maybe-sent already-sent"},
		"held":            {store: scripted{reserve: ErrHeld}, want: "maybe-sent already-sent"},
		"the store fails": {store: scripted{reserve: down}, want: "maybe-sent state-unavailable", settled: []Outcome{NotDone}},
		"not allowed":     {store: scripted{earlier: true}, amount: "101", want: "refused field-refused"},
	} {
		a := shop(t, &c.store, `
grants:
  refund:
    principal: web
    upstream: shop
    method: POST
    path: /refunds
    fields: {id: {}, amount: {min: 1, max: 100}}
    daily: {amount: amount, max: 1000, once: [id]}
`)
		a.SetSuspensions(c.stops, 1)
		w := httptest.NewRecorder()
		amount := c.amount
		if amount == "" {
			amount = "5"
		}
		r := httptest.NewRequest("POST", "https://shop.example.com/refunds", strings.NewReader(`{"id":"1","amount":`+amount+`}`))
		r.RequestURI = "/refunds"
		r.Header.Set("Content-Type", "application/json")
		a.ServeHTTP(w, r)
		if got := w.Header().Get(HeaderResult) + " " + w.Header().Get(HeaderReason); got != c.want || !slices.Equal(c.store.settled, c.settled) {
			t.Errorf("%s: %s, settled %v; want %s, %v", name, got, c.store.settled, c.want, c.settled)
		}
		for _, r := range c.store.taken {
			// The default answerTimeout and the time to write down how the call ended.
			if r.Until.Sub(r.At) < 30*time.Second+ledgerTimeout {
				t.Errorf("%s: a person could release it after %s", name, r.Until.Sub(r.At))
			}
			if a.Holds(r.Attempt) {
				t.Errorf("%s: the attempt has ended and is still held", name)
			}
		}
	}
}
