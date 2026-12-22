package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// picky takes the end of an attempt only after it has refused it as often as the test says; -1 is for ever.
type picky struct {
	Ledger
	mu      sync.Mutex
	refuses map[string]int
	written map[string]Outcome
}

func (p *picky) Settle(_ context.Context, _, attempt string, o Outcome) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := p.refuses[attempt]; n != 0 {
		p.refuses[attempt] = n - 1
		return errors.New("down")
	}
	p.written[attempt] = o
	return nil
}

// The store may refuse for long, and one outcome it never takes does not hold up the others.
func TestSettlerRepeats(t *testing.T) {
	store := &picky{refuses: map[string]int{"never": -1, "slow": 4}, written: map[string]Outcome{}}
	s := newSettler(store, slog.New(slog.DiscardHandler))
	s.pause = time.Millisecond
	for attempt, o := range map[string]Outcome{"never": Unknown, "slow": Done, "fine": NotDone} {
		s.begin(attempt)
		s.end(Reservation{ID: "x", Attempt: attempt}, o)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		s.mu.Lock()
		left := len(s.waiting)
		s.mu.Unlock()
		if left == 1 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%d are waiting", left)
		}
	}
	s.close()
	if len(store.written) != 2 || store.written["slow"] != Done || store.written["fine"] != NotDone || !s.open["never"] || len(s.open) != 1 {
		t.Errorf("written %v, open %v", store.written, s.open)
	}
}

// While the store is down, only so many attempts are kept. None of them is given up for a new one, and when the store
// is back there is room again.
func TestAttemptsAreBounded(t *testing.T) {
	down := errors.New("down")
	store := &scripted{reserve: down, settle: down}
	a := shop(t, store, `
grants:
  refund:
    principal: web
    upstream: shop
    method: POST
    path: /refunds
    fields: {id: {}, amount: {}}
    daily: {amount: amount, max: 1000, once: [id]}
`)
	// The test repeats the writes itself.
	a.settler.pause = time.Hour
	refund := func() *Failure {
		d := &Decision{Method: "POST", Target: &Target{}, Document: &Document{Fields: []Field{{Path: "id", Value: "1"}, {Path: "amount", Value: "5"}}}, limited: a.active.Spec.Grants["refund"]}
		_, f := a.reserve(t.Context(), d, time.Second)
		return f
	}
	for i := range maxOpen + 20 {
		if f := refund(); f != stateUnavailable {
			t.Fatalf("call %d: %v", i, f)
		}
	}
	if len(store.taken) != maxOpen || a.Unwritten() != maxOpen {
		t.Fatalf("%d reservations were tried and %d ends wait, want %d of both", len(store.taken), a.Unwritten(), maxOpen)
	}
	for _, r := range store.taken {
		if !a.Holds(r.Attempt) {
			t.Fatal("an attempt was given up")
		}
	}
	store.reserve, store.settle = nil, nil
	a.settler.close()
	if a.Unwritten() != 0 {
		t.Errorf("%d ends still wait", a.Unwritten())
	}
	if f := refund(); f != nil {
		t.Errorf("the store is back: %v", f)
	}
}

// slow is a store that takes every end, the first repeated one only when the test lets it.
type slow struct {
	Ledger
	started chan struct{}
	goOn    chan struct{}
	written int
}

func (s *slow) Settle(context.Context, string, string, Outcome) error {
	if s.written++; s.written == 1 {
		close(s.started)
		<-s.goOn
	}
	return nil
}

// The process ends while the store takes one end after another. The write that runs may finish, whatever it takes. The
// rest is written within the one time limit of the stop, and what does not fit is named in the log.
func TestStopDuringTheWrites(t *testing.T) {
	for name, c := range map[string]struct{ patience, write time.Duration }{
		"there is time": {time.Minute, 0},
		"there is none": {50 * time.Millisecond, 200 * time.Millisecond},
	} {
		logs := &strings.Builder{}
		store := &slow{started: make(chan struct{}), goOn: make(chan struct{})}
		s := newSettler(store, slog.New(slog.NewTextHandler(logs, nil)))
		s.pause, s.patience = 20*time.Millisecond, c.patience
		s.mu.Lock()
		for i := range 20 {
			r := Reservation{ID: "x", Attempt: fmt.Sprint("a", i, ".")}
			s.open[r.Attempt] = true
			s.waiting = append(s.waiting, settlement{r, NotDone})
		}
		s.done = make(chan struct{})
		go s.repeat(s.done)
		s.mu.Unlock()
		<-store.started
		closed := make(chan struct{})
		go func() { defer close(closed); s.close() }()
		<-s.ctx.Done()
		time.Sleep(c.write)
		close(store.goOn)
		<-closed
		want := 20
		if c.write > c.patience {
			want = 1
		}
		if lost := strings.Count(logs.String(), "is lost"); store.written != want || lost != 20-want {
			t.Errorf("%s: %d were written and %d named as lost, want %d and %d", name, store.written, lost, want, 20-want)
		}
	}
}
