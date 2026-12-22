package core

import (
	"context"
	"errors"
	"log/slog"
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
